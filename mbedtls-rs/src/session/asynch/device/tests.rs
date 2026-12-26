//! Real client over loopback, including the private post-handshake gate.
extern crate std;

use self::std::alloc::{alloc_zeroed, dealloc, Layout};
use self::std::io::{BufRead, BufReader};
use self::std::net::{Shutdown, TcpStream};
use self::std::process::{Command, Stdio};
use self::std::time::Duration;
use self::std::{boxed::Box, vec::Vec};
use core::cell::Cell;
use core::future::Future;
use core::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use core::task::{Context, Waker};
use embedded_io::ErrorKind;
use rand::SeedableRng;

use super::*;

// Count live C allocations including the same 16-byte headers as the firmware.
// Rust socket/test allocations aren't part of this number.
static LIVE: AtomicUsize = AtomicUsize::new(0);

unsafe extern "C" fn allocate(count: usize, size: usize) -> *mut c_void {
    let Some(bytes) = count.checked_mul(size).and_then(|n| n.checked_add(16)) else {
        return core::ptr::null_mut();
    };
    let Ok(layout) = Layout::from_size_align(bytes, 16) else {
        return core::ptr::null_mut();
    };
    // SAFETY: nonzero layout, aligned size prefix reserved above.
    unsafe {
        let base = alloc_zeroed(layout);
        if base.is_null() {
            return core::ptr::null_mut();
        }
        base.cast::<usize>().write(bytes);
        LIVE.fetch_add(bytes, Relaxed);
        base.add(16).cast()
    }
}

unsafe extern "C" fn release(pointer: *mut c_void) {
    if !pointer.is_null() {
        // SAFETY: installed as a pair before the first allocation. The
        // stored size and alignment reconstruct the original layout.
        unsafe {
            let base = pointer.cast::<u8>().sub(16);
            let bytes = base.cast::<usize>().read();
            LIVE.fetch_sub(bytes, Relaxed);
            dealloc(base, Layout::from_size_align_unchecked(bytes, 16));
        }
    }
}

struct Socket<'a> {
    tcp: TcpStream,
    case: &'static str,
    sent_change_cipher_spec: bool,
    paused: &'a Cell<bool>,
}

impl ErrorType for Socket<'_> {
    type Error = ErrorKind;
}

impl Read for Socket<'_> {
    async fn read(&mut self, buffer: &mut [u8]) -> Result<usize, ErrorKind> {
        // Stop just before the server Finished, after a matching callback.
        if self.sent_change_cipher_spec {
            match self.case {
                "cancel" => {
                    self.paused.set(true);
                    core::future::pending().await
                }
                "timeout" => return Err(ErrorKind::TimedOut),
                _ => {}
            }
        }
        std::io::Read::read(&mut self.tcp, buffer).map_err(|_| ErrorKind::Other)
    }
}

impl Write for Socket<'_> {
    async fn write(&mut self, data: &[u8]) -> Result<usize, ErrorKind> {
        // This transport writes entire records. Check the actual wire offer.
        match data[0] {
            20 => self.sent_change_cipher_spec = true,
            22 if data[5] == 1 && !self.sent_change_cipher_spec => {
                if !matches!(self.case, "resume" | "skipped") {
                    check_hello(data);
                }
            }
            23 => assert!(matches!(self.case, "setup" | "renewed" | "issued" | "pinned")),
            _ => {}
        }
        std::io::Write::write_all(&mut self.tcp, data).map_err(|_| ErrorKind::Other)?;
        Ok(data.len())
    }

    async fn flush(&mut self) -> Result<(), ErrorKind> {
        Ok(())
    }
}

fn check_hello(record: &[u8]) {
    let hello = &record[9..];
    assert_eq!(&hello[..2], &[3, 3]);
    assert_eq!(hello[34], 0, "no session id");
    let suites_len = u16::from_be_bytes([hello[35], hello[36]]) as usize;
    let suites = hello[37..37 + suites_len].chunks_exact(2)
        .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
        .filter(|id| *id != 0xff) // empty renegotiation info SCSV
        .collect::<Vec<_>>();
    assert_eq!(suites, [0xc02c, 0xc02b, 0xc030, 0xc02f]);
    let compression = &hello[37 + suites_len..];
    let mut extensions = &compression[1 + compression[0] as usize + 2..];
    while !extensions.is_empty() {
        let kind = u16::from_be_bytes([extensions[0], extensions[1]]);
        assert!(!matches!(kind, 35 | 41 | 42 | 43), "ticket, PSK, early data or TLS 1.3");
        extensions = &extensions[4 + u16::from_be_bytes([extensions[2], extensions[3]]) as usize..];
    }
}

// The socket blocks in these host tests. Pending means a cooperative ECC
// yield or the deliberate pause before Finished.
fn run<F: Future>(future: F) -> F::Output { run_counted(future).0 }

fn run_counted<F: Future>(future: F) -> (F::Output, usize) {
    let mut future = core::pin::pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    for pauses in 0..100_000 {
        if let core::task::Poll::Ready(value) = future.as_mut().poll(&mut context) {
            return (value, pauses);
        }
    }
    panic!("unexpected pending handshake");
}

fn fingerprint(hex: &str) -> Fingerprint {
    core::array::from_fn(|index| u8::from_str_radix(&hex[2 * index..2 * index + 2], 16).unwrap())
}

async fn request(stream: &mut (impl Read<Error = SessionError> + Write), request: &[u8]) {
    stream.write_all(request).await.unwrap();
    stream.flush().await.unwrap();
    let mut reply = [0; 2];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"OK");
}

#[test]
fn openssl_device_handshakes() {
    // SAFETY: the sole lib test sets the allocator before any Mbed TLS use.
    assert_eq!(unsafe { mbedtls_platform_set_calloc_free(Some(allocate), Some(release)) }, 0);
    #[cfg(feature = "ecp-restartable")]
    crate::ecp::set_restartable_max_ops(1);
    let rng = rand::rngs::StdRng::from_rng(&mut rand::rng());
    let tls = crate::Tls::new(Box::leak(Box::new(rng))).unwrap();
    for algorithm in ["rsa", "ec"] {
        let cancelled_calculations = if cfg!(feature = "ecp-restartable") { 4 } else { 0 };
        let mut server = Command::new("python3")
            .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/src/session/asynch/device/server.py"))
            .arg(algorithm).arg(std::env::current_exe().unwrap().parent().unwrap())
            .args(["setup", "wrong", "same-name", "no-cert", "renewed", "issued"])
            .args(core::iter::repeat_n("cancel-ecc", cancelled_calculations))
            .args(["cancel", "timeout", "pinned", "resume", "skipped", "skipped", "same-name"])
            .stdout(Stdio::piped()).spawn().unwrap();
        let mut lines = BufReader::new(server.stdout.take().unwrap()).lines();
        let pin = fingerprint(&lines.next().unwrap().unwrap());
        let other = fingerprint(&lines.next().unwrap().unwrap());
        let port: u16 = lines.next().unwrap().unwrap().parse().unwrap();
        let paused = Cell::new(false);
        let socket = |case| {
            let tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            Socket { tcp, case, sent_change_cipher_spec: false, paused: &paused }
        };


        let mut setup_socket = socket("setup");
        let (setup, offered) = run(Stream::setup(tls.reference(), &mut setup_socket)).unwrap();
        assert_eq!(offered, pin);
        let connected = LIVE.load(Relaxed);
        let mut identity = setup.into_identity_io();
        let unauthorized = b"GET /info HTTP/1.1\r\nHost: meter.local\r\nAuthorization: token\r\nAccept-Encoding: identity\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
        let public = b"GET /info HTTP/1.1\r\nHost: meter.local\r\nAccept-Encoding: identity\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
        assert_eq!(run(identity.write(unauthorized)), Err(SessionError::Io(ErrorKind::InvalidInput)));
        run(request(&mut identity, public));
        assert_eq!(run(identity.write(public)), Err(SessionError::Io(ErrorKind::InvalidInput)));
        drop(identity);
        setup_socket.tcp.shutdown(Shutdown::Write).unwrap();
        let baseline = LIVE.load(Relaxed);
        std::println!("{algorithm} connected TLS allocations: {} bytes", connected - baseline);
        for case in ["wrong", "same-name"] {
            assert_eq!(run(Stream::connect(tls.reference(), &mut socket(case), pin)).err(), Some(Error::KeyMismatch { offered: other }));
            assert_eq!(LIVE.load(Relaxed), baseline);
        }
        assert_eq!(run(Stream::connect(tls.reference(), &mut socket("no-cert"), pin)).err(), Some(Error::Handshake));
        let mut renewed = socket("renewed");
        let (stream, pauses) = run_counted(Stream::connect(tls.reference(), &mut renewed, pin));
        std::println!("{algorithm} handshake pauses: {pauses}");
        // Two ECDH calculations, plus two signature checks for ECDSA.
        #[cfg(feature = "ecp-restartable")]
        assert!(pauses > 50, "{algorithm} must give way during its calculations");
        run(request(&mut stream.unwrap(), b"GET / HTTP/1.0\r\n\r\n"));
        drop(renewed);
        assert_eq!(LIVE.load(Relaxed), baseline);
        let mut issued = socket("issued");
        let (stream, issued_pauses) = run_counted(Stream::connect(tls.reference(), &mut issued, pin));
        std::println!("{algorithm} handshake pauses with a separate issuer: {issued_pauses}");
        #[cfg(feature = "ecp-restartable")]
        assert!(issued_pauses > pauses, "{algorithm} must also give way while checking the issuer's signature");
        run(request(&mut stream.unwrap(), b"GET / HTTP/1.0\r\n\r\n"));
        drop(issued);
        assert_eq!(LIVE.load(Relaxed), baseline);
        // Every pause is inside a calculation here, because the socket blocks.
        for step in 0..cancelled_calculations {
            let mut cancelled = socket("cancel-ecc");
            let mut pending = Box::pin(Stream::connect(tls.reference(), &mut cancelled, pin));
            let mut context = Context::from_waker(Waker::noop());
            for _ in 0..=step * pauses / cancelled_calculations {
                assert!(pending.as_mut().poll(&mut context).is_pending());
            }
            assert!(LIVE.load(Relaxed) > baseline);
            drop(pending);
            cancelled.tcp.shutdown(Shutdown::Write).unwrap();
            assert_eq!(LIVE.load(Relaxed), baseline, "{algorithm} cancelled at step {step}");
        }
        let mut cancelled = socket("cancel");
        let mut pending = Box::pin(Stream::connect(tls.reference(), &mut cancelled, pin));
        let mut context = Context::from_waker(Waker::noop());
        for _ in 0..10_000 {
            assert!(pending.as_mut().poll(&mut context).is_pending());
            if paused.get() { break; }
        }
        assert!(paused.get(), "cancel after the leaf match, before server Finished");
        assert!(LIVE.load(Relaxed) > baseline);
        drop(pending);
        cancelled.tcp.shutdown(Shutdown::Write).unwrap();
        assert_eq!(LIVE.load(Relaxed), baseline);
        let mut timed_out = socket("timeout");
        assert_eq!(run(Stream::connect(tls.reference(), &mut timed_out, pin)).err(), Some(Error::Timeout));
        timed_out.tcp.shutdown(Shutdown::Write).unwrap();
        assert_eq!(LIVE.load(Relaxed), baseline);

        // Reach inside the private stream only in this test. Force a real
        // TLS 1.2 resumption through the ordinary Session API. The server
        // confirms reuse. Even a successful handshake cannot pass the gate
        // without a fresh callback, including after a previous match.
        let mut pinned_socket = socket("pinned");
        let mut pinned = run(Stream::connect(tls.reference(), &mut pinned_socket, pin)).unwrap();
        assert_eq!(pinned.transport().tcp.peer_addr().unwrap().port(), port);
        run(request(&mut pinned, b"GET / HTTP/1.0\r\n\r\n"));
        let saved = pinned.session.save().unwrap();
        run(pinned.session.close()).unwrap();
        drop(pinned);
        pinned_socket.tcp.shutdown(Shutdown::Write).unwrap();
        let config = SessionConfig::Client(ClientSessionConfig {
            auth_mode: AuthMode::Optional,
            max_version: Some(TlsVersion::Tls1_2),
            ..ClientSessionConfig::new()
        });
        let mut resumed = Session::new(tls.reference(), socket("resume"), &config).unwrap();
        let result = run(resumed.connect_with_session(&saved));
        assert_eq!(result, Ok(()));
        assert_eq!(run(verify_session(resumed, Some(pin))).err(), Some(Error::Handshake));
        drop(saved);

        // Force skipped verification during a full handshake too. OpenSSL
        // requires both handshakes to finish, then receive only EOF.
        let skipped = SessionConfig::Client(ClientSessionConfig {
            auth_mode: AuthMode::None,
            max_version: Some(TlsVersion::Tls1_2),
            ..ClientSessionConfig::new()
        });
        for expected in [Some(pin), None] {
            let session = Session::new(tls.reference(), socket("skipped"), &skipped).unwrap();
            assert_eq!(run(verify_session(session, expected)).err(), Some(Error::Handshake));
        }
        assert_eq!(run(Stream::connect(tls.reference(), &mut socket("same-name"), pin)).err(), Some(Error::KeyMismatch { offered: other }));
        assert_eq!(LIVE.load(Relaxed), baseline);
        assert!(server.wait().unwrap().success());
    }
}
