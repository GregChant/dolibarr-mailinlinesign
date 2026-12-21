import base64
import re
import sys
from email import policy
from email.parser import BytesParser
from pathlib import Path

root = Path(sys.argv[1])
png = base64.b64decode(
    (Path(__file__).parent / "fixture.php")
    .read_text()
    .split("$png = '")[1]
    .split("'")[0]
)
assert {"signed", "plain", "twice", "other", "media", "offer"} <= {
    p.stem for p in root.glob("*.eml")
}
for path in root.glob("*.eml"):
    msg = BytesParser(policy=policy.default).parsebytes(path.read_bytes())
    assert len(msg.get_all("MIME-Version")) == 1
    assert msg["Reply-To"].addresses[0].addr_spec == "reply@example.test"
    assert "hidden@example.test" not in str(msg)
    assert not any(p.defects for p in msg.walk()), path
    signed = path.stem in {"signed", "plain", "wire", "managed"}
    assert (msg.get_content_type() == "multipart/signed") == signed
    if path.stem == "plain":
        assert msg.get_payload(0).get_content().splitlines() == [
            "Texte été",
            ".",
            "Fin",
        ]
        continue
    images = [p for p in msg.walk() if p.get_content_maintype() == "image"]
    html = next(
        p for p in msg.walk() if p.get_content_type() == "text/html"
    ).get_content()
    related = next(p for p in msg.walk() if p.get_content_type() == "multipart/related")
    assert len(images) == 1 and images[0] in related.get_payload(), path
    assert images[0].get_payload(decode=True) == png
    assert images[0].get_content_disposition() == "inline"
    ids = re.findall('src="cid:([^"]+)"', html)
    assert len(ids) == (2 if path.stem == "twice" else 1), path
    assert all("@" in i and images[0]["Content-ID"] == "<" + i + ">" for i in ids), path
    assert "data:image" not in html and "viewimage.php" not in html, path
    pdf = [p for p in msg.walk() if p.get_content_type() == "application/pdf"]
    if path.stem == "twice":
        assert not pdf
    else:
        assert (
            len(pdf) == 1
            and pdf[0].get_payload(decode=True) == (root / "test.pdf").read_bytes()
        )
        assert pdf[0].get_filename() == "test.pdf"
    print(path.stem, "OK")
