"""Binary-fidelity tests for build_internal_key (0x5eab0c0) and
resolve_value (0x5f09e90) in tools/record_write_115.py.

Pins:
  - 0x5eab0de..0x5eab10d: EncodeVarint32 receives len(key) + len(second) + 8
    (via `lea 0x8(%rdx,%r13,1),%esi`), including the varint width transition
    when len(second) pushes the combined length past 0x7f.
  - 0x5f09eb2..0x5f09f1b: width is loaded as a 32-bit dword (`mov 0x6c(%rdi),%edx`);
    when u32(width) == 0 (`test %edx,%edx; je 0x5f09ee0`) resolve_value returns
    immediately without dereferencing direct or invoking hash64; nonzero widths
    compare at 32-bit width against {1, 2, 4, 8}.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import record_write_115 as m


def test_build_internal_key_includes_second_length():
    built = m.build_internal_key(b"ab", 3, second=b"cd")
    # len(key) + len(second) + 8 = 2 + 2 + 8 = 12 (0x0c)
    assert built["bytes"][:1] == b"\x0c", built["bytes"][:4]
    assert built["varint_len"] == 1
    assert built["bytes"][1:5] == b"abcd"
    assert built["total"] == 1 + 2 + 2 + 8
    decoded = m.parse_key_length(built["bytes"], 0)
    assert decoded == (12, 1)

    # Crossing the 1-byte -> 2-byte varint32 boundary via second:
    # len(key)=115 -> 115+8 = 123 (1 byte), + len(second)=10 -> 133 (2 bytes).
    built_wide = m.build_internal_key(b"k" * 115, 9, second=b"s" * 10)
    assert built_wide["varint_len"] == 2
    assert built_wide["bytes"][:2] == m.encode_varint32(133)
    assert built_wide["bytes"][2:117] == b"k" * 115
    assert built_wide["bytes"][117:127] == b"s" * 10
    assert built_wide["total"] == 2 + 115 + 10 + 8
    assert m.parse_key_length(built_wide["bytes"], 0) == (133, 2)


def test_resolve_value_zero_width_early_return_and_u32_mask():
    calls = []

    def boom_hash(data, seed):
        calls.append((data, seed))
        raise AssertionError("hash64 must not run when u32(width) == 0")

    # Zero width with null direct and hash64=None (or raising hash64)
    # returns early at 0x5f09eba..0x5f09ebc without hashing.
    out = bytearray(b"\xCC" * 8)
    assert m.resolve_value(None, b"k", b"v", 1, 7, 0, out, None) == (0, 0)
    assert out == bytearray(b"\xCC" * 8)
    assert m.resolve_value(None, b"k", b"v", 1, 7, 0, out, boom_hash) == (0, 0)
    assert calls == []

    # High bits above bit 31 are ignored by `mov 0x6c(%rdi),%edx`:
    # width = 1 << 32 has low dword 0 (early return, no hash calls).
    assert m.resolve_value(None, b"k", b"v", 1, 7, 1 << 32, out, boom_hash) == (0, 0)
    assert calls == []

    # width = (1 << 32) | 4 has low dword 4 -> stores 4 little-endian bytes.
    out4 = bytearray(8)
    resolved, stored = m.resolve_value(
        0x1122334455667788, b"k", b"v", 1, 7, (1 << 32) | 4, out4, None
    )
    assert resolved == 0x1122334455667788
    assert stored == 4
    assert out4[:4] == b"\x88\x77\x66\x55"
    assert out4[4:] == b"\x00\x00\x00\x00"


if __name__ == "__main__":
    test_build_internal_key_includes_second_length()
    test_resolve_value_zero_width_early_return_and_u32_mask()
    print("ALL 2 TESTS PASSED")
