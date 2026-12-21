"""Serve synthetic SMTP dialogues only on a randomly assigned loopback port."""
import base64
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import threading

root = Path(sys.argv[2])
password = (root / "private/1/test.pass").read_bytes().strip()
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(root / "server.crt", root / "server.key")
user = b"test@example.test"


def dialogue(conn, case):
    def reply(line):
        conn.sendall(line + b"\r\n")

    def read():
        line = stream.readline(65536)
        if not line:
            raise EOFError
        return line.rstrip(b"\r\n")

    conn.settimeout(8)
    if case in ("send", "wrong-host", "plain-auth", "probe-return", "probe-rejected", "send-return"):
        try:
            conn = ctx.wrap_socket(conn, server_side=True)
        except ssl.SSLError:
            if case == "wrong-host":
                return
            raise
        if case == "wrong-host":
            # TLS 1.3 may complete the handshake before the client rejects the name.
            try:
                assert conn.recv(1) == b"", "sent data to a mismatched server"
            except (ssl.SSLError, ConnectionResetError):
                pass
            return
    stream = conn.makefile("rb")
    reply(b"220 smtp.example.test")
    assert read().startswith(b"EHLO ")
    if case in ("probe", "refused", "no-tls"):
        reply(b"250 STARTTLS")
        assert read() == b"STARTTLS"
        if case == "no-tls":
            reply(b"454 TLS unavailable")
            assert stream.readline() == b""
            return
        reply(b"220 Ready for TLS")
        stream.close()
        conn = ctx.wrap_socket(conn, server_side=True)
        stream = conn.makefile("rb")
        assert read().startswith(b"EHLO ")
    reply(b"250 AUTH LOGIN PLAIN")
    if case == "plain-auth":
        assert read() == b"AUTH PLAIN"
        reply(b"334 continue")
        assert base64.b64decode(read()) == b"\0" + user + b"\0" + password
    else:
        assert read() == b"AUTH LOGIN"
        reply(b"334 VXNlcm5hbWU6")
        assert base64.b64decode(read()) == user
        reply(b"334 UGFzc3dvcmQ6")
        assert base64.b64decode(read()) == password
    if case == "refused":
        reply(b"535 Invalid account")
        assert stream.readline() == b""
        return
    reply(b"235 Authentication succeeded")
    if case == "probe":
        assert read() == b"QUIT"
        return
    if case in ("probe-return", "probe-rejected", "send-return"):
        assert read() == b"MAIL FROM: <bounce@example.test>"
        if case.startswith("probe-"):
            reply(b"550 rejected" if case == "probe-rejected" else b"250 OK")
            assert read() == b"QUIT"
            return
    else:
        assert read() == b"MAIL FROM: <sender@example.test>"
    reply(b"250 OK")
    line = read()
    assert line.startswith(b"RCPT TO:")
    while line.startswith(b"RCPT TO:"):
        reply(b"250 OK")
        line = read()
    assert line == b"DATA"
    reply(b"354 go")
    message = b"\n".join(iter(read, b"."))
    assert b"sender@example.test" in message
    assert b"bounce@example.test" not in message
    assert b"hidden@example.test" not in message
    reply(b"250 accepted")
    assert read() == b"QUIT"


with socket.socket() as server:
    server.bind(("127.0.0.1", 0))
    server.settimeout(10)
    server.listen(1)
    completed = []

    def serve():
        for case in ("probe", "send", "refused", "no-tls", "wrong-host", "plain-auth", "probe-return", "probe-rejected", "send-return"):
            conn, _ = server.accept()
            with conn:
                dialogue(conn, case)
            completed.append(case)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    subprocess.run(
        [
            "php", "-d", "disable_functions=" + os.environ["MIS_DISABLED"],
            "-d", "openssl.cafile=" + str(root / "ca.pem"),
            "smtp_tls.php", sys.argv[1], str(root), str(server.getsockname()[1]),
        ],
        check=True, timeout=45,
    )
    thread.join(10)
    assert len(completed) == 9
