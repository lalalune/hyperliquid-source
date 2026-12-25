"""Regression test: configure_host (0x609e510) returns kOk on serialize/parse failure.

fn-609e510-host.objdump.txt:
  - 0x609e5d6..0x609e637: caller sret Status (%rbx) receives id_configure_helper result (kOk == 0).
  - 0x609e80f..0x609e82b: serialize writes stack temp 0x70(%rsp); non-zero low byte jumps to
    0x609e93e -> 0x609ea03 without overwriting (%rbx), skipping parse and merge.
  - 0x609e896..0x609e8b2: parse writes stack temp 0x60(%rsp); non-zero low byte jumps to
    0x609e934 -> 0x609ea03 without overwriting (%rbx), skipping merge.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools"))
from options_map_host_e510_115 import INVALID_ARGUMENT, OK, configure_host


OPTS = {"flag_u32": 1, "flag_u8": 0, "delimiter": "; ", "sanity": 255, "readahead": 524288}
OBJ = {"id": "myid", "name": "MyOptions", "nickname": None, "slot16_override": None}


def test_serialize_error_leaves_sret_ok_and_skips_parse():
    parse_called = []
    st, out, cmap, note = configure_host(
        "MyOptions", OPTS, OBJ, {"keep": "1"}, "<default>",
        lambda _o: (INVALID_ARGUMENT, "a=2"),
        lambda text: parse_called.append(text) or (OK, {"a": "2"}, ""),
    )
    assert (st, out, cmap, note) == (OK, "MyOptions", {"keep": "1"}, "serialize error")
    assert parse_called == []


def test_parse_error_leaves_sret_ok_and_skips_merge():
    st, out, cmap, note = configure_host(
        "MyOptions", OPTS, OBJ, {"keep": "1"}, "<default>",
        lambda _o: (OK, "bad"),
        lambda _t: (INVALID_ARGUMENT, {"should_not_merge": "9"}, "err"),
    )
    assert (st, out, cmap, note) == (OK, "MyOptions", {"keep": "1"}, "parse error")


if __name__ == "__main__":
    test_serialize_error_leaves_sret_ok_and_skips_parse()
    test_parse_error_leaves_sret_ok_and_skips_merge()
    print("ALL 2 TESTS PASSED")
