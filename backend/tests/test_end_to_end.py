"""End-to-end tests through the real Flask API. Needs tests/samples (python tests/make_samples.py SRC SCRATCH)."""
import io
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
from harness import analyze, client, fetch  # noqa: E402

S = Path(__file__).parent / "samples"
pytestmark = pytest.mark.skipif(not S.exists(), reason="run make_samples.py first")
SECRET = b"flag{steglab_sample_payload}"


def recovered(snap):
    return [(f["name"], fetch(snap, f["url"])) for f in snap["recovered_files"]]


def has_secret(snap, needle=SECRET):
    return any(needle in data for _, data in recovered(snap))


def highs(snap):
    return [h for h in snap["highlights"] if h["confidence"] == "high"]


@pytest.mark.parametrize("name", ["02_ragibson_lsb_n2.png", "03_jakekarnes.png", "04_hugohrban_lsb2.png",
                                  "05_isteg_plain_1bit.png", "11_wav8_ragibson_n2.wav",
                                  "12_wav16_ragibson_n2.wav", "13_wav16_wavsteg_py_n2.wav"])
def test_payload_recovered(name):
    snap = analyze(S / name)
    assert snap["counts"]["error"] == 0
    assert has_secret(snap)


def test_isteg_encrypted_needs_password():
    assert not has_secret(analyze(S / "06_isteg_enc_2bit.png", "wrong"))
    assert has_secret(analyze(S / "06_isteg_enc_2bit.png", "hunter2"))


def test_umahmood_zip_and_image():
    snap = analyze(S / "07_umahmood.png")
    assert has_secret(snap)
    assert any(i["name"] == "tiny_hidden_image.png" for i in snap["gallery"]["recovered_images"])


def test_png_tamper_repaired():
    for n in ("08_png_hidden_rows.png", "09_png_bad_ihdr_crc.png"):
        snap = analyze(S / n)
        assert snap["counts"]["error"] == 0
        assert any(i["name"].startswith("repaired_400x300") for i in snap["gallery"]["recovered_images"])


def test_text_chunk_and_zero_width():
    assert any("flag{in_a_text_chunk}" in h["text"] for h in analyze(S / "10_png_text_private_chunk.png")["highlights"])
    assert has_secret(analyze(S / "15_zero_width.txt"), b"flag{zero_width_ok}")


@pytest.mark.parametrize("name", ["00_cover_clean.png", "16_clean.jpg"])
def test_clean_controls_have_no_highlights(name):
    snap = analyze(S / name)
    assert snap["counts"]["error"] == 0
    assert not highs(snap)


def test_results_in_registry_order():
    snap = analyze(S / "00_cover_clean.png")
    orders = [r["order"] for r in snap["results"]]
    assert orders == sorted(orders)


def test_api_safety():
    snap = analyze(S / "00_cover_clean.png")
    jid = snap["job_id"]
    assert client.get(f"/api/jobs/{jid}/files/../../etc/passwd").status_code == 404
    assert client.get("/api/jobs/nope").status_code == 404
    assert client.post("/api/analyze", data={}).status_code == 400
    assert client.post("/api/analyze", data={"file": (io.BytesIO(b""), "e")}, content_type="multipart/form-data").status_code == 400
    assert client.get(f"/api/jobs/{jid}/download").status_code == 200


def test_arbitrary_binary_does_not_crash():
    import os
    snap = analyze_bytes(os.urandom(5000))
    assert snap["counts"]["error"] == 0


def analyze_bytes(b):
    p = Path(__import__("tempfile").mkstemp(suffix=".bin")[1])
    p.write_bytes(b)
    try:
        return analyze(p)
    finally:
        p.unlink()


def test_stegx_needs_correct_password():
    p = S / "17_stegx.png"   # made with: stegx encode -i 00_cover_clean.png -f secret.txt -o 17_stegx.png -p 'Sup3r-secret-pw!'
    if not p.exists():
        pytest.skip("stegx sample missing")
    assert has_secret(analyze(p, "Sup3r-secret-pw!"))
    assert not has_secret(analyze(p, "wrong"))


def test_openstego_plain_and_password():
    if not (S / "19_openstego_pw.png").exists():
        pytest.skip("openstego samples missing")
    assert has_secret(analyze(S / "18_openstego_plain.png"))
    assert has_secret(analyze(S / "19_openstego_pw.png", "openpw1"))
    assert not has_secret(analyze(S / "19_openstego_pw.png", "bad"))


@pytest.mark.parametrize("name,pw,ok", [("21_steghide_pw.jpg", "stegpw1", True), ("21_steghide_pw.jpg", "wrong", False),
                                        ("22_steghide_nopw.jpg", None, True), ("23_outguess_key.jpg", "ogkey1", True),
                                        ("24_outguess_nokey.jpg", None, True), ("20_jsteg.jpg", None, True)])
def test_jpeg_tools(name, pw, ok):
    if not (S / name).exists():
        pytest.skip("sample missing (needs steghide/outguess/jsteg to generate)")
    assert has_secret(analyze(S / name, pw)) == ok
