"""Capture one synthetic message at 127.0.0.1. No relay, DNS or external delivery."""

import os
import socket
import subprocess
import sys
import threading
from pathlib import Path

root = Path(sys.argv[2])
with socket.socket() as server:
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    server.settimeout(8)

    def capture_one(name):
        conn, _ = server.accept()
        with conn, conn.makefile("rb") as reader:
            conn.settimeout(8)
            conn.sendall(b"220 test\r\n")
            recipients = []
            while True:
                cmd = reader.readline()
                if not cmd or cmd.startswith(b"QUIT"):
                    return
                if cmd.startswith(b"RCPT TO:"):
                    recipients.append(cmd.partition(b"<")[2].split(b">")[0])
                if cmd.startswith(b"DATA"):
                    conn.sendall(b"354 ok\r\n")
                    data = bytearray()
                    while True:
                        line = reader.readline()
                        if line == b".\r\n":
                            break
                        assert line.endswith(b"\r\n") and len(line) <= 1000
                        data.extend(line[1:] if line.startswith(b"..") else line)
                    assert sorted(recipients) == [
                        b"cc@example.test",
                        b"hidden@example.test",
                        b"to@example.test",
                    ]
                    (root / name).write_bytes(data)
                conn.sendall(b"250 ok\r\n")

    def capture():
        capture_one("wire.eml")
        capture_one("unsigned.eml")

    t = threading.Thread(target=capture, daemon=True)
    t.start()
    subprocess.run(
        [
            "php",
            "-d",
            "disable_functions=" + os.environ["MIS_DISABLED"],
            "scenarios.php",
            sys.argv[1],
            str(root),
            str(server.getsockname()[1]),
        ],
        check=True,
        timeout=20,
    )
    t.join(10)
    assert (root / "wire.eml").is_file() and (root / "unsigned.eml").is_file()
