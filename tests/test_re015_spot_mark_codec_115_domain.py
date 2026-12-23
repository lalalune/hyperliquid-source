"""recon tag/cap/length domain: negative tag aliased ExternalPerp / crashed."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import re015_spot_mark_codec_115 as codec  # noqa: E402

def _refuses(fn):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError("out-of-domain input was not refused")

def test_negative_and_oversized_tag_refused():
    for tag in (-1, -5, 256, 1 << 20):
        _refuses(lambda tag=tag: codec.recon_tag_name(tag))
        _refuses(lambda tag=tag: codec.recon_serialize(tag, 8, 0))

def test_negative_or_inverted_cap_length_refused():
    for cap, length in ((-1, 0), (8, -1), (4, 8), (0, 1)):
        _refuses(lambda cap=cap, length=length: codec.recon_serialize(0, cap, length))

def test_well_formed_unchanged():
    assert codec.recon_tag_name(0) == b"Spot"
    assert codec.recon_tag_name(1) == b"Mark"
    assert codec.recon_tag_name(255) == b"ExternalPerp"
    assert codec.recon_serialize(0, 8, 0)[:3] == (b"\xa4Spot", [], 5)
    assert codec.recon_serialize(2, 0, 0)[0] == b"\xacExternalPerp"
