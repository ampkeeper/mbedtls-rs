"""Throwaway OpenSSL peers for the device client tests (Python ssl uses OpenSSL)."""

import hashlib
import socket
import ssl
import subprocess
import sys
import tempfile


def openssl(*args):
    return subprocess.check_output(["openssl", *args], stderr=subprocess.PIPE)


def certificate(name, key, address, issuer=()):
    openssl("req", "-new", "-x509", "-sha256", "-days", "1", "-key", key,
            "-subj", "/CN=" + address, "-addext", "subjectAltName=IP:" + address,
            "-out", name, *issuer)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(name, key)
    return context


def read_record(client):
    header = client.recv(5, socket.MSG_WAITALL)
    assert len(header) == 5
    length = int.from_bytes(header[3:], "big")
    payload = client.recv(length, socket.MSG_WAITALL)
    assert len(payload) == length
    return header[0], payload


def omit_certificate(client, context):
    # Let OpenSSL select a real suite and produce the normal first flight.
    # Deliver its ServerHello, then skip straight to ServerHelloDone.
    kind, hello = read_record(client)
    assert kind == 22 and hello[0] == 1
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    peer = context.wrap_bio(incoming, outgoing, server_side=True)
    incoming.write(b"\x16\x03\x03" + len(hello).to_bytes(2, "big") + hello)
    try:
        peer.do_handshake()
    except ssl.SSLWantReadError:
        pass
    flight = outgoing.read()
    end = 5 + int.from_bytes(flight[3:5], "big")
    assert flight[0] == 22 and flight[5] == 2 and flight[9:11] == b"\x03\x03"
    assert flight[end] == 22 and flight[end + 5] == 11  # Certificate withheld
    suite = 44 + flight[43]
    assert flight[suite:suite + 2] in (b"\xc0\x30", b"\xc0\x2c")
    client.sendall(flight[:end] + bytes.fromhex("16 03 03 00 04 0e 00 00 00"))
    # Fatal unexpected_message at the missing Certificate, then EOF.
    # No client key exchange or application data may precede or follow it.
    assert read_record(client) == (21, bytes([2, 10]))
    assert not client.recv(1)


def serve(listener, context, case):
    with listener.accept()[0] as client:
        client.settimeout(5)
        if case == "no-cert":
            return omit_certificate(client, context)
        try:
            connection = context.wrap_socket(client, server_side=True)
        except (ssl.SSLError, ConnectionResetError):
            assert case in ("wrong", "same-name", "cancel", "cancel-ecc", "timeout"), case
            return
        with connection:
            assert case not in ("wrong", "same-name", "cancel-ecc"), case
            assert connection.session_reused == (case == "resume"), case
            assert connection.cipher()[0] in (
                "ECDHE-RSA-AES256-GCM-SHA384", "ECDHE-ECDSA-AES256-GCM-SHA384")
            if case in ("setup", "renewed", "issued", "pinned"):
                request = connection.recv(1024)
                assert request == (b"GET /info HTTP/1.1\r\nHost: meter.local\r\nAccept-Encoding: identity\r\n"
                                   b"Cache-Control: no-cache\r\nConnection: close\r\n\r\n" if case == "setup"
                                   else b"GET / HTTP/1.0\r\n\r\n"), request
                connection.sendall(b"OK")
            # Require EOF without a single application byte on every failure.
            try:
                assert not connection.recv(1), case
                if case == "pinned":
                    connection.unwrap().close()  # clean shutdown keeps the session ID cached
            except ConnectionResetError:
                pass


algorithm, directory, *cases = sys.argv[1:]
with tempfile.TemporaryDirectory(dir=directory) as work:
    def key(name):
        path = work + "/" + name
        options = ("rsa", "-pkeyopt", "rsa_keygen_bits:2048") if algorithm == "rsa" else (
            "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1")
        openssl("genpkey", "-algorithm", *options, "-out", path)
        public = openssl("pkey", "-in", path, "-pubout", "-outform", "DER")
        print(hashlib.sha256(public).hexdigest(), flush=True)
        return path

    original = key("original.key")
    replacement = key("other.key")
    normal = certificate(work + "/cert", original, "127.0.0.1")
    # The same device key, certified by a separate P-256 issuer.
    openssl("req", "-new", "-x509", "-sha256", "-days", "1", "-subj", "/CN=issuer",
            "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
            "-keyout", work + "/issuer.key", "-out", work + "/issuer")
    issued = certificate(work + "/issued", original, "127.0.0.1",
                         ("-CA", work + "/issuer", "-CAkey", work + "/issuer.key"))
    with open(work + "/issued", "a") as chain, open(work + "/issuer") as issuer:
        chain.write(issuer.read())
    issued.load_cert_chain(work + "/issued", original)
    contexts = {
        "issued": issued,
        "renewed": certificate(work + "/renewed", original, "127.0.0.2"),
        "same-name": certificate(work + "/same", replacement, "127.0.0.1"),
        "wrong": certificate(work + "/wrong", replacement, "127.0.0.2"),
    }
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(10)
        print(listener.getsockname()[1], flush=True)
        for case in cases:
            serve(listener, contexts.get(case, normal), case)
