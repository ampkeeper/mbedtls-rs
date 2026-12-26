//! Local devices with self-signed certificates. The leaf SPKI is the identity.
//! A stream owns exactly one handshake. Never expose the underlying Session
//! (close + implicit reconnect or loading a saved session could bypass the pin).

use core::ffi::{c_int, c_void};
use core::marker::PhantomData;

use embedded_io_async::{ErrorType, Read, Write};

use super::Session;
use crate::sys::*;
use crate::{AuthMode, ClientSessionConfig, SessionConfig, SessionError, TlsGroup, TlsReference, TlsVersion};

const SUITES: &[i32] = &[
    MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 as i32,
    MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 as i32,
    MBEDTLS_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 as i32,
    MBEDTLS_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 as i32,
];

pub type Fingerprint = [u8; 32];

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    KeyMismatch { offered: Fingerprint },
    Handshake,
    Timeout,
}

pub enum Pinned {}
pub enum Setup {}

/// Setup has no raw I/O. Only a pinned stream can be used as a general
/// HTTP transport.
///
/// ```compile_fail
/// use mbedtls_rs::{device::{Stream, Setup}, io::{Read, Write}};
/// async fn login<T: Read + Write>(stream: &mut Stream<'_, '_, T, Setup>) {
///     stream.write_all(b"Authorization: token").await.unwrap();
/// }
/// ```
///
/// ```compile_fail
/// use mbedtls_rs::{device::Stream, io::{Read, Write}, TlsReference};
/// async fn owned<T: Read + Write>(tls: TlsReference<'_>, socket: T) {
///     let _ = Stream::connect(tls, socket, [0; 32]).await;
/// }
/// ```
pub struct Stream<'a, 'socket, T: Read + Write, Mode> {
    session: Session<'a, &'socket mut T>,
    mode: PhantomData<Mode>,
}

impl<'a, 'socket, T: Read + Write> Stream<'a, 'socket, T, Pinned> {
    /// Dropping the future drops the session and returns the socket borrow.
    pub async fn connect(tls: TlsReference<'a>, socket: &'socket mut T, pin: Fingerprint) -> Result<Self, Error> {
        let (session, _) = handshake(tls, socket, Some(pin)).await?;
        Ok(Self { session, mode: PhantomData })
    }

    /// Inspect the underlying transport without consuming the pinned session.
    pub fn transport(&self) -> &T { self.session.stream }
}

impl<'a, 'socket, T: Read + Write> Stream<'a, 'socket, T, Setup> {
    pub async fn setup(tls: TlsReference<'a>, socket: &'socket mut T) -> Result<(Self, Fingerprint), Error> {
        let (session, offered) = handshake(tls, socket, None).await?;
        Ok((Self { session, mode: PhantomData }, offered))
    }

    /// Bridge to the firmware HTTP exchange. Its encoder supplies the whole
    /// request on the first write. Reject any other shape before TLS sees it.
    pub fn into_identity_io(self) -> impl Read<Error = SessionError> + Write + use<'a, 'socket, T> {
        IdentityIo { session: self.session, sent: false }
    }
}

struct IdentityIo<'a, T: Read + Write> {
    session: Session<'a, T>,
    sent: bool,
}

impl<T: Read + Write> ErrorType for IdentityIo<'_, T> {
    type Error = SessionError;
}

impl<T: Read + Write> Read for IdentityIo<'_, T> {
    async fn read(&mut self, buffer: &mut [u8]) -> Result<usize, Self::Error> {
        self.session.read(buffer).await
    }
}

impl<T: Read + Write> Write for IdentityIo<'_, T> {
    async fn write(&mut self, request: &[u8]) -> Result<usize, Self::Error> {
        if request.is_empty() { return Ok(0); }
        let authority = request.strip_prefix(b"GET /info HTTP/1.1\r\nHost: ")
            .or_else(|| request.strip_prefix(b"GET /shelly HTTP/1.1\r\nHost: "))
            .and_then(|rest| rest.strip_suffix(b"\r\nAccept-Encoding: identity\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n"));
        if self.sent || !authority.is_some_and(|host| !host.is_empty() && host.iter().all(|byte| {
            byte.is_ascii_alphanumeric() || b".-:[]".contains(byte)
        })) {
            return Err(SessionError::Io(embedded_io::ErrorKind::InvalidInput));
        }
        // No second request or retry after a partial or cancelled write.
        self.sent = true;
        self.session.write_all(request).await?;
        Ok(request.len())
    }

    async fn flush(&mut self) -> Result<(), Self::Error> {
        self.session.flush().await
    }
}

impl<T: Read + Write> ErrorType for Stream<'_, '_, T, Pinned> {
    type Error = SessionError;
}

impl<T: Read + Write> Read for Stream<'_, '_, T, Pinned> {
    async fn read(&mut self, buffer: &mut [u8]) -> Result<usize, Self::Error> {
        self.session.read(buffer).await
    }
}

impl<T: Read + Write> Write for Stream<'_, '_, T, Pinned> {
    async fn write(&mut self, buffer: &[u8]) -> Result<usize, Self::Error> {
        self.session.write(buffer).await
    }

    async fn flush(&mut self) -> Result<(), Self::Error> {
        self.session.flush().await
    }
}

struct Check {
    expected: Option<Fingerprint>,
    verdict: Option<Result<Fingerprint, Error>>,
}

unsafe extern "C" fn verify(context: *mut c_void, certificate: *mut mbedtls_x509_crt, depth: c_int, _flags: *mut u32) -> c_int {
    if depth != 0 {
        return 0;
    }
    // SAFETY: Mbed TLS calls synchronously with the parsed certificate and
    // the exclusive Check installed for this handshake below.
    let (Some(check), Some(leaf)) = (unsafe { (context.cast::<Check>().as_mut(), certificate.as_ref()) }) else {
        return MBEDTLS_ERR_X509_FATAL_ERROR;
    };
    let spki = &leaf.pk_raw;
    if spki.p.is_null() || spki.len == 0 {
        return MBEDTLS_ERR_X509_FATAL_ERROR;
    }
    let mut hash = [0; 32];
    // SAFETY: pk_raw spans the DER SubjectPublicKeyInfo in the live leaf.
    // Zero selects SHA-256, which writes exactly 32 bytes.
    if unsafe { mbedtls_sha256(spki.p, spki.len, hash.as_mut_ptr(), 0) } != 0 {
        return MBEDTLS_ERR_X509_FATAL_ERROR;
    }
    if check.expected.is_some_and(|expected| expected != hash) {
        check.verdict = Some(Err(Error::KeyMismatch { offered: hash }));
        // VERIFY_OPTIONAL tolerates ordinary X.509 errors, including
        // CERT_VERIFY_FAILED. This error must abort instead.
        return MBEDTLS_ERR_X509_FATAL_ERROR;
    }
    check.verdict = Some(Ok(hash));
    0
}

async fn handshake<'a, T: Read + Write>(
    tls: TlsReference<'a>, socket: T, expected: Option<Fingerprint>,
) -> Result<(Session<'a, T>, Fingerprint), Error> {
    let config = SessionConfig::Client(ClientSessionConfig {
        auth_mode: AuthMode::Optional,
        min_version: TlsVersion::Tls1_2,
        max_version: Some(TlsVersion::Tls1_2), // no TLS 1.3 early data
        key_exchange_groups: Some(&[TlsGroup::Secp256r1]),
        ciphersuites: Some(SUITES),
        ..ClientSessionConfig::new()
    });
    let state = super::SessionState::new_with(&config, |config| {
        // SAFETY: exclusive initialized configuration, before ssl_setup.
        unsafe {
            mbedtls_ssl_conf_session_tickets(config, MBEDTLS_SSL_SESSION_TICKETS_DISABLED as c_int);
            mbedtls_ssl_conf_renegotiation(config, MBEDTLS_SSL_RENEGOTIATION_DISABLED as c_int);
        }
    }).map_err(|_| Error::Handshake)?;
    verify_session(Session::from_state(tls, socket, state), expected).await
}

async fn verify_session<'a, T: Read + Write>(
    session: Session<'a, T>, expected: Option<Fingerprint>,
) -> Result<(Session<'a, T>, Fingerprint), Error> {
    let mut check = Check { expected, verdict: None };
    let mut session = session;
    // SAFETY: check lives in this pinned future, declared before the session
    // so it outlives session teardown on cancellation. No Rust access while
    // C holds the pointer. Remove it before returning the connected session.
    unsafe {
        mbedtls_ssl_set_verify(session.state.ssl_context.as_mut_ptr(), Some(verify), (&raw mut check).cast());
    }
    // Always a fresh context and connect(), never connect_with_session().
    let result = session.connect().await;
    // SAFETY: exclusive access again, handshake has returned.
    unsafe { mbedtls_ssl_set_verify(session.state.ssl_context.as_mut_ptr(), None, core::ptr::null_mut()) };
    match (check.verdict, result) {
        (Some(Ok(offered)), Ok(())) => Ok((session, offered)),
        (Some(Err(mismatch)), _) => Err(mismatch),
        (_, Err(SessionError::Io(embedded_io::ErrorKind::TimedOut))) => Err(Error::Timeout),
        _ => Err(Error::Handshake), // includes success without a leaf callback
    }
}

#[cfg(test)]
mod tests;
