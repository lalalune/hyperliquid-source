"""Tests for node #115's flag-variant index leaf at 0x5f6b740.

Each case is a target-grounded expectation read off the verbatim
disassembly in research/work-items/RE-001-flag-variant-115/.
Run from the repository root: python3 tests/test_flag_variant_115.py
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from flag_variant_115 import flag_variant, site_disposition  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-001-flag-variant-115"


def check(name, actual, expected):
    if actual != expected:
        raise AssertionError("%s: got %r, want %r" % (name, actual, expected))


def expect_raises(name, func, *args):
    try:
        func(*args)
    except ValueError:
        return
    raise AssertionError("%s: expected ValueError" % name)


def main():
    count = 0

    # Zero-flag arm returns field - 1; nonzero-flag arm field - 2.
    check("zero flag basic", flag_variant({0x10: 10}, 0), 9)
    count += 1
    check("nonzero flag basic", flag_variant({0x10: 10}, 1), 8)
    count += 1
    check("flag 0xff nonzero", flag_variant({0x10: 10}, 0xFF), 8)
    count += 1
    # Only the low byte of the flag participates.
    check("flag 0x100 acts as zero", flag_variant({0x10: 10}, 0x100), 9)
    count += 1
    check("flag 0x101 acts as one", flag_variant({0x10: 10}, 0x101), 8)
    count += 1
    # Wrapping edges, modulo 2**32.
    check("field 0 zero flag wraps", flag_variant({0x10: 0}, 0), 0xFFFFFFFF)
    count += 1
    check("field 0 nonzero flag wraps", flag_variant({0x10: 0}, 7), 0xFFFFFFFE)
    count += 1
    check("field 2 zero flag to one", flag_variant({0x10: 2}, 0), 1)
    count += 1
    check("field 2 nonzero flag to zero", flag_variant({0x10: 2}, 3), 0)
    count += 1
    check("field 1 zero flag to zero", flag_variant({0x10: 1}, 0), 0)
    count += 1
    check("field 1 nonzero flag wraps to max",
          flag_variant({0x10: 1}, 1), 0xFFFFFFFF)
    count += 1
    check("field max zero flag", flag_variant({0x10: 0xFFFFFFFF}, 0),
          0xFFFFFFFE)
    count += 1
    check("field max nonzero flag", flag_variant({0x10: 0xFFFFFFFF}, 9),
          0xFFFFFFFD)
    count += 1
    # The two arms differ by exactly 1 for the same field.
    for field in (0, 1, 2, 100, 0x80000000, 0xFFFFFFFF):
        diff = (flag_variant({0x10: field}, 0)
                - flag_variant({0x10: field}, 1)) & 0xFFFFFFFF
        check("arm gap field %#x" % field, diff, 1)
        count += 1
    # Missing-field guard: a partially known record must not
    # silently model.
    expect_raises("missing field", flag_variant, {}, 0)
    count += 1
    # Bool/float inputs are still rejected; integer inputs are
    # read at native width (field/leaf/ebx/virtual dword, flag
    # qword in rsi with only its low byte tested).
    for name, func, args in (
            ("bool field", flag_variant, ({0x10: True}, 0)),
            ("float field", flag_variant, ({0x10: 10.0}, 0)),
            ("bool flag", flag_variant, ({0x10: 10}, True)),
            ("float flag", flag_variant, ({0x10: 10}, 0.0)),
            ("bool leaf", site_disposition, (True, 1, 1)),
            ("bool virtual", site_disposition, (9, 9, True)),
            ("float virtual", site_disposition, (9, 9, 1.0))):
        expect_raises(name, func, *args)
        count += 1
    check("wide field and flag read at native width",
          flag_variant({0x10: (1 << 32) + 10}, 1 << 64), 9)
    count += 1
    check("negative field is all-ones dword",
          flag_variant({0x10: -1}, -256), 0xFFFFFFFE)
    count += 1
    check("wide ebx and virtual read at dword width",
          site_disposition(9, (1 << 32) + 9, 1 << 32), "away")
    count += 1
    check("under-signed virtual wraps to positive dword",
          site_disposition(9, 9, -(1 << 31) - 1), "continue")
    count += 1
    # Widest valid register values still model exactly.
    check("max flag low byte", flag_variant({0x10: 10}, (1 << 64) - 1), 8)
    count += 1
    # Site disposition, end to end: leaf result through the
    # caller comparison and the virtual-call gate.
    check("site mismatch away",
          site_disposition(flag_variant({0x10: 10}, 0), 8, 1), "away")
    count += 1
    check("site match virtual zero away",
          site_disposition(flag_variant({0x10: 10}, 0), 9, 0), "away")
    count += 1
    check("site match virtual negative away",
          site_disposition(flag_variant({0x10: 10}, 0), 9, -1), "away")
    count += 1
    check("site match virtual positive continues",
          site_disposition(flag_variant({0x10: 10}, 0), 9, 1), "continue")
    count += 1
    # The virtual result is a signed 32-bit pattern: raw eax patterns
    # with the sign bit set are negative, not large positives.
    check("site match virtual sign-bit pattern away",
          site_disposition(flag_variant({0x10: 10}, 0), 9,
                           0x80000000), "away")
    count += 1
    check("site match virtual all-ones pattern away",
          site_disposition(flag_variant({0x10: 10}, 0), 9,
                           0xFFFFFFFF), "away")
    count += 1
    check("site match virtual max positive pattern continues",
          site_disposition(flag_variant({0x10: 10}, 0), 9,
                           0x7FFFFFFF), "continue")
    count += 1
    check("site nonzero-flag match continues",
          site_disposition(flag_variant({0x10: 10}, 5), 8, 42), "continue")
    count += 1
    # Int subclasses are not exact native words: a subclass
    # __and__ could flip the flag low byte (0x100 zero-low-byte
    # zero reading as nonzero), the leaf/ebx match, or the virtual
    # sign gate, so every field actually read refuses subclasses.
    class _Sub(int):
        pass

    class _Flip(int):
        def __and__(self, other):
            return int.__and__(int(self) + 1, other)

    for name, func, args in (
            ("subclass field", flag_variant, ({0x10: _Sub(10)}, 0)),
            ("flip field", flag_variant, ({0x10: _Flip(10)}, 0)),
            ("subclass flag", flag_variant, ({0x10: 10}, _Sub(0))),
            ("flip flag 0x100", flag_variant, ({0x10: 10}, _Flip(0x100))),
            ("subclass leaf", site_disposition, (_Sub(9), 9, 1)),
            ("flip leaf", site_disposition, (_Flip(8), 9, 1)),
            ("subclass ebx", site_disposition, (9, _Sub(9), 1)),
            ("flip ebx", site_disposition, (9, _Flip(8), 1)),
            ("subclass virtual", site_disposition, (9, 9, _Sub(1))),
            ("flip virtual", site_disposition, (9, 9, _Flip(0)))):
        expect_raises(name, func, *args)
        count += 1
    # The virtual result stays unread on a leaf mismatch, subclass
    # spelling included.
    check("subclass virtual unread on mismatch",
          site_disposition(9, 8, _Flip(0)), "away")
    count += 1
    # The obj record is read exactly: a list holding 0x10 among
    # its elements, a float key aliasing the offset, and a dict
    # subclass answering contains/getitem itself are not the
    # documented offset map, even when each would spell field
    # 0x10 == 10 through duck-typing.
    class _Lying(dict):
        def __contains__(self, key):
            return True

        def __getitem__(self, key):
            return 10

    for name, obj in (
            ("list obj", [0x10] + [0] * 15 + [10]),
            ("tuple obj", tuple([0x10] + [0] * 15 + [10])),
            ("float key", {16.0: 10}),
            ("lying dict subclass", _Lying()),
            ("dict subclass", type("_Sub", (dict,), {})({0x10: 10})),
            ("none obj", None),
            ("str obj", "x")):
        expect_raises(name, flag_variant, obj, 0)
        count += 1
    # Other offsets stay unread, and the documented map still
    # models both arms exactly.
    check("extra offsets unread",
          flag_variant({0x10: 10, 0x18: "x", "note": None}, 0), 9)
    count += 1
    check("exact obj nonzero arm", flag_variant({0x10: 10}, 1), 8)
    count += 1
    # Packet checks: digest-bound semantic records, single site.
    records = json.loads((PACKET / "records.json").read_text())
    check("records digest", records["artifact_sha256"],
          "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
    count += 1
    check("records task", records["task"], "RE-001")
    count += 1
    check("records census",
          records["census"]["leaf_0x5f6b740"]["direct_calls"], ["0x5df5bff"])
    count += 1
    check("records carry no instruction detail",
          "endbr64" in json.dumps(records), False)
    count += 1

    print("%d checks passed" % count)


if __name__ == "__main__":
    main()
