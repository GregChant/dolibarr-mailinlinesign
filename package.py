from hashlib import sha256
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

root = Path(__file__).resolve().parent
out = root / "dist/module_mailinlinesign-0.6.0.zip"
out.parent.mkdir(exist_ok=True)
files = [
    "README.md",
    "LICENSE",
    "SECURITY.md",
    "src/Der.php",
    "src/Distribution.php",
    "src/Revocation.php",
    "admin/setup.php",
    "admin/smtp.php",
    "admin/smtp.tpl.php",
    "src/SmtpProfile.php",
    "src/Routing.php",
    "src/SmtpStorage.php",
    "src/SmtpTransport.php",
    "class/actions_mailinlinesign.class.php",
    "core/modules/modMailinlinesign.class.php",
    "src/Content.php",
    "src/Signature.php",
    "src/SocketMessage.php",
    "src/Policy.php",
    "src/Trust.php",
    "src/Settings.php",
    "src/Vault.php",
    "src/TestMail.php",
    "admin/settings.tpl.php",
]
with ZipFile(out, "w") as zipfile:
    for name in files:
        info = ZipInfo("mailinlinesign/" + name, (2026, 12, 21, 0, 0, 0))
        info.external_attr = 0o100644 << 16
        zipfile.writestr(info, (root / name).read_bytes(), compress_type=ZIP_DEFLATED)
with ZipFile(out) as zipfile:
    assert zipfile.testzip() is None
    for name in files:
        assert zipfile.read("mailinlinesign/" + name) == (root / name).read_bytes()
digest = sha256(out.read_bytes()).hexdigest()
out.with_suffix(".zip.sha256").write_text(digest + "  " + out.name + "\n")
print(out.name, digest)
