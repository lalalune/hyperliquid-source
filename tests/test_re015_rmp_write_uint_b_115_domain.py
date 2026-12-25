"""max8/tzcnt u64 domain: negatives silently returned 8 / 0."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import re015_rmp_write_uint_b_115 as tool  # noqa: E402

def _refuses(fn):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError("out-of-domain input was not refused")

def test_out_of_u64_refused():
    for x in (-1, -8, 1 << 64, 1 << 80):
        _refuses(lambda x=x: tool.max8(x))
        _refuses(lambda x=x: tool.tzcnt(x))

def test_well_formed_unchanged():
    assert tool.max8(0) == 8
    assert tool.max8(4) == 8
    assert tool.max8(16) == 16
    assert tool.tzcnt(0) == 64
    assert tool.tzcnt(8) == 3
    assert tool.tzcnt(1 << 63) == 63
