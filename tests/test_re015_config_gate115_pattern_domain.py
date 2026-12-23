"""Pattern elements: bytearray/short/str patterns silently matched or missed."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import re015_config_gate115 as gate  # noqa: E402

def _refuses(fn):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError("malformed pattern was not refused")

def test_field_match_malformed_patterns_refused():
    v = b"a" * 26
    for patterns in ([(bytearray(v), 7)], [(b"a" * 10, 7)], [("a" * 26, 7)],
                     [(v, True)], [(v, "7")], [(v, 7), (b"short", 1)]):
        _refuses(lambda patterns=patterns: gate.field_match(v, patterns))

def test_chain_key_match_malformed_patterns_refused():
    for patterns in ([(bytearray(b"x"), 3)], [("x", 3)], [(b"x", True)], [(b"x", None)]):
        _refuses(lambda patterns=patterns: gate.chain_key_match(b"x", patterns))

def test_well_formed_unchanged():
    assert gate.field_match(b"a" * 26, [(b"a" * 26, 7)]) == 7
    assert gate.field_match(b"b" * 26, [(b"a" * 26, 7)]) == 13
    assert gate.field_match(b"short", [(b"a" * 26, 7)]) is None
    assert gate.chain_key_match(b"x", [(b"x", 3)]) == 3
    assert gate.chain_key_match(b"y", [(b"x", 3)]) is None
