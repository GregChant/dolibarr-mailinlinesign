"""Capture one synthetic message at 127.0.0.1. No relay, DNS or external delivery."""

import os
import socket
import subprocess
import sys
import threading
from pathlib import Path

root = Path(sys.argv[2])
routing = sys.argv[3:] == ["routing"]
names = ("preview.eml", "alone.eml") if routing else ("wire.eml", "unsigned.eml")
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
                    expected = [
                        b"cc@example.test",
                        b"hidden@example.test",
                        b"to@example.test",
                    ]
                    if routing:
                        expected = [b"sender@example.test"]
                        if name == "preview.eml":
                            expected.append(b"archive@example.test")
                        assert b"archive@example.test" not in data
                        assert b"\nbcc:" not in data.lower()
                    assert sorted(recipients) == sorted(expected)
                    (root / name).write_bytes(data)
                conn.sendall(b"250 ok\r\n")

    def capture():
        for name in names:
            capture_one(name)

    t = threading.Thread(target=capture, daemon=True)
    t.start()
    subprocess.run(
        [
            "php",
            "-d",
            "disable_functions=" + os.environ["MIS_DISABLED"],
            "routing.php" if routing else "scenarios.php",
            sys.argv[1],
            str(root),
            str(server.getsockname()[1]),
        ],
        check=True,
        timeout=20,
    )
    t.join(10)
    assert all((root / name).is_file() for name in names)
