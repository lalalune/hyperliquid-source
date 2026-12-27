"""Tests for tools/group_report_formatter_115.py (node #115, RE-001).

Run with pytest when available, or directly: python3 this file.
"""

import json
import math
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from group_report_formatter_115 import (
    _c_percent_d,
    _compaction_count,
    _group_element_count,
    format_group_report,
)

PACKET = Path(__file__).resolve().parents[1] / "research" / "work-items" / "RE-001-group-report-formatter-115"


def _obj(**over):
    obj = {
        "flag_a90": 1,
        "count": 0,
        "af8": 0.0,
        "af0": 0,
        "arr18": [0],
        "max_score": 0.0,
        "bd0": 0,
        "bc8": 0,
        "b38": 0,
    }
    obj.update(over)
    return obj


def test_normal_empty_count_strips_bracket():
    out = format_group_report(_obj(), [])
    assert out == "files] max score 0.00"


def test_normal_group_lines_and_max_score():
    out = format_group_report(
        _obj(count=3, max_score=1.5),
        [(0, 16), (16, 40), (40, 40)])
    assert out == "files[2 3 0] max score 1.50"


def test_special_prefix_line():
    out = format_group_report(
        _obj(flag_a90=0, count=2, af8=2.5, af0=1, arr18=[100, 200]),
        [(0, 8), (8, 32)])
    assert out == ("base level 1 level multiplier 2.50 max bytes base 200 "
                   "files[1 3] max score 0.00")


def test_af8_unread_on_both_skip_edges():
    # Either branch to 0x5f6c363 skips the load at 0x5f6c347.
    for flag, count, groups in (
        (1, 0, []), (1, 2, [(0, 8), (0, 16)]), (0, 1, [(0, 8)]),
        (0, 0, []), (0, 0xffffffff, []), (0x101, 2, [(0, 8), (0, 16)]),
    ):
        obj = _obj(flag_a90=flag, count=count, max_score=1.5)
        expected = format_group_report(obj, groups)
        assert expected.startswith("files") and expected.endswith("] max score 1.50")
        del obj["af8"]
        assert format_group_report(obj, groups) == expected
        obj["af8"] = object()
        assert format_group_report(obj, groups) == expected


def test_af8_still_read_after_both_gates():
    obj = _obj(flag_a90=0, count=2, af8=2.0, af0=0, arr18=[64], max_score=1.5)
    assert format_group_report(obj, [(0, 8), (0, 16)]) == (
        "base level 0 level multiplier 2.00 max bytes base 64 "
        "files[1 2] max score 1.50")


def test_special_gate_requires_flag_zero_count_gt1_nonzero_af8():
    base = dict(flag_a90=0, count=2, af8=2.5, af0=0, arr18=[7])
    # af8 == 0.0: normal path, no prefix.
    assert format_group_report(_obj(**{**base, "af8": 0.0}), [(0, 8), (8, 16)]) == \
        "files[1 1] max score 0.00"
    # -0.0 compares equal to +0.0: normal path.
    assert format_group_report(_obj(**{**base, "af8": -0.0}), [(0, 8), (8, 16)]) == \
        "files[1 1] max score 0.00"
    # Flag nonzero: normal path even with count > 1 and af8 != 0.
    assert format_group_report(_obj(**{**base, "flag_a90": 1}), [(0, 8), (8, 16)]) == \
        "files[1 1] max score 0.00"
    # Count 1: normal path even with flag 0 and af8 != 0.
    assert format_group_report(_obj(**{**base, "count": 1}), [(0, 8)]) == \
        "files[1] max score 0.00"


def test_special_gate_nan_takes_special_branch():
    out = format_group_report(
        _obj(flag_a90=0, count=1 + 1, af8=math.nan, af0=0, arr18=[9]),
        [(0, 8), (8, 16)])
    assert out.startswith("base level 0 level multiplier nan max bytes base 9 ")


def test_compaction_suffix_and_arithmetic():
    out = format_group_report(
        _obj(count=1, bd0=0x100, bc8=0x80, b38=5),
        [(0, 8)])
    assert out == "files[1] max score 0.00 (13 files need compaction)"
    assert _compaction_count(0x100, 0x80, 5) == 13


def test_compaction_negative_difference_wraps_unsigned():
    # (0 - 16) >> 4 arithmetic is -1, printed as %zu: 2**64 - 1.
    assert _compaction_count(0, 16, 0) == (1 << 64) - 1
    out = format_group_report(_obj(count=1, bd0=0, bc8=16, b38=0), [(0, 8)])
    assert out.endswith(" (18446744073709551615 files need compaction)")


def test_group_count_arithmetic_shift_and_percent_d_truncation():
    assert _group_element_count(0, 12) == 1
    assert _group_element_count(16, 0) == -2
    # A count above 2**32 prints as its low 32 bits under %d.
    assert _c_percent_d((1 << 32) + 5) == 5
    out = format_group_report(
        _obj(count=1), [(0, ((1 << 32) + 5) * 8)])
    assert out == "files[5] max score 0.00"


def test_only_first_count_groups_are_read():
    out = format_group_report(
        _obj(count=1), [(0, 8), (8, 80), (80, 800)])
    assert out == "files[1] max score 0.00"


def test_negative_count_reads_no_groups():
    out = format_group_report(_obj(count=-3), [(0, 8)])
    assert out == "files] max score 0.00"


def test_max_score_formatting():
    out = format_group_report(_obj(count=0, max_score=3.14159), [])
    assert out == "files] max score 3.14"
    out = format_group_report(_obj(count=0, max_score=2.5), [])
    assert out == "files] max score 2.50"


def test_packet_records_match_window_and_artifact():
    records = json.loads((PACKET / "records.json").read_text())
    assert records["task"] == "RE-001"
    assert records["artifact"]["sha256"] == \
        "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    window = records["windows"]["formatter"]
    assert window["address"] == "0x5f6c320"
    assert window["end"] == "0x5f6c4d7"
    assert window["bytes"] == 439
    assert (PACKET / "formatter_0x5f6c320.objdump").exists()


def test_flag_byte_and_count_read_at_native_width():
    # The flag is the byte at obj+0xa90 (cmpb $0,0xa90 at 0x5f6c338)
    # and the count is the signed 32-bit field at obj+0x10 (cmpl $1
    # at 0x5f6c341; mov/test/jle at 0x5f6c380), so bits above those
    # widths cannot change the outcome: 256 is flag byte 0, and a
    # count dword with the sign bit set is negative.
    special = dict(flag_a90=256, count=2, af8=2.5, af0=0, arr18=[7])
    assert format_group_report(_obj(**special), [(0, 8), (8, 16)]) == \
        ("base level 0 level multiplier 2.50 max bytes base 7 "
         "files[1 1] max score 0.00")
    assert format_group_report(
        _obj(**{**special, "flag_a90": 257}), [(0, 8), (8, 16)]) == \
        "files[1 1] max score 0.00"
    for raw_count in (0xFFFFFFFF, 0x80000000):
        assert format_group_report(_obj(count=raw_count), [(0, 8)]) == \
            "files] max score 0.00"
    # Bits above bit 31 are not part of the count: 2**32 + 1 is
    # count 1 (no special prefix, one group), 2**32 + 2 is count 2.
    base = dict(flag_a90=0, af8=2.5, af0=0, arr18=[7])
    assert format_group_report(
        _obj(**base, count=(1 << 32) + 1), [(0, 8), (8, 24)]) == \
        "files[1] max score 0.00"
    assert format_group_report(
        _obj(**base, count=(1 << 32) + 2), [(0, 8), (8, 24)]) == \
        ("base level 0 level multiplier 2.50 max bytes base 7 "
         "files[1 2] max score 0.00")


def test_negative_base_level_does_not_wrap_arr18():
    # af0 is a signed 32-bit level indexing the qword array at
    # obj+0x18: level -1 reads before the array natively, so the
    # model must guard it instead of Python-wrapping to arr18[-1]
    # (which printed "max bytes base 200" for arr18=[100, 200]).
    try:
        format_group_report(
            _obj(flag_a90=0, count=2, af8=2.5, af0=-1,
                 arr18=[100, 200]),
            [(0, 8), (0, 16)])
    except IndexError:
        pass
    else:
        raise AssertionError("negative base level was not guarded")


def test_base_level_range_applies_only_to_the_prefix():
    groups = [(0, 8), (0, 16)]
    args = dict(count=2, af8=2.5, arr18=[100, 200])
    for raw in (0xffffffff, 0x80000000, 2):
        obj = _obj(**args, flag_a90=0, af0=raw)
        try:
            format_group_report(obj, groups)
        except IndexError:
            pass
        else:
            raise AssertionError(f"accepted an unavailable base level {raw:#x}")
        obj["flag_a90"] = 1
        assert format_group_report(obj, groups) == "files[1 2] max score 0.00"
    obj = _obj(**args, flag_a90=0, af0=(1 << 32) + 1)
    assert format_group_report(obj, groups).startswith(
        "base level 1 level multiplier 2.50 max bytes base 200 ")



def test_native_width_exactness():
    # Flag/count/af0/group endpoints/compaction qwords and the
    # double fields: bool must not alias 1. af0 is unread off the
    # special arm.
    assert format_group_report(_obj(af0=True), []) == \
        "files] max score 0.00"
    special = {"flag_a90": 0, "count": 2, "af8": 2.5,
               "arr18": [100, 200]}
    for over, groups in (({"flag_a90": True}, []),
                         ({"count": True}, []),
                         ({**special, "af8": True}, [(0, 8), (8, 16)]),
                         ({"max_score": True}, []),
                         ({"b38": True}, []),
                         ({**special, "af0": True}, [(0, 8), (8, 16)]),
                         ({"count": 1}, [(True, 8)]),
                         ({"count": 1}, [(0, True)])):
        try:
            format_group_report(_obj(**over), groups)
        except ValueError:
            pass
        else:
            raise AssertionError("bool native field not refused: %r" % (over,))


def test_group_and_arr18_container_shapes():
    # Dict/bytes containers must not alias the group pairs or
    # the qword array; unread arms stay unread.
    for groups in ({0: (0, 8)}, [{0: 0, 8: 8}], [b"\x00\x08"],
                   ["\x00\x08"], [(0, 8, 16)]):
        try:
            format_group_report(_obj(count=1), groups)
        except ValueError:
            pass
        else:
            raise AssertionError("group shape not refused: %r" % (groups,))
    try:
        format_group_report(_obj(count=2), [(0, 8)])
    except ValueError:
        pass
    else:
        raise AssertionError("count past groups not refused")
    for arr18 in ({0: 7, 1: 9}, b"\x07\x09"):
        try:
            format_group_report(
                _obj(flag_a90=0, count=2, af8=2.5, af0=0, arr18=arr18),
                [(0, 8), (8, 16)])
        except ValueError:
            pass
        else:
            raise AssertionError("arr18 shape not refused: %r" % (arr18,))
    assert format_group_report(_obj(count=1), [[0, 8]]) == \
        "files[1] max score 0.00"
    assert format_group_report(_obj(count=-1), {0: (0, 8)}) == \
        "files] max score 0.00"



def test_doubles_outside_double_range_refuse():
    # An int past the double range has no binary-double
    # spelling: refuse it with the model's ValueError instead
    # of float()'s bare OverflowError, and a missing read
    # field refuses instead of a raw KeyError.
    obj = _obj(flag_a90=0, count=2)
    del obj["af8"]
    try:
        format_group_report(obj, [(0, 8), (8, 16)])
    except ValueError:
        pass
    else:
        raise AssertionError("missing af8 not refused")
    for bad in (_obj(flag_a90=0, count=2, af8=10 ** 400),
                _obj(max_score=10 ** 400)):
        try:
            format_group_report(bad, [(0, 16), (0, 8)])
        except ValueError:
            pass
        else:
            raise AssertionError("out-of-range double not refused")

def test_str_subclass_field_keys_are_not_the_record():
    class S(str):
        pass
    obj = {S(k): v for k, v in _obj().items()}
    try:
        format_group_report(obj, [])
    except ValueError:
        pass
    else:
        raise AssertionError("str-subclass field keys not refused")
    assert format_group_report(_obj(), []) == "files] max score 0.00"

def test_metaclass_eq_lie_cannot_alias_exact_shapes():
    # `type(x) in (list, tuple)` / `(int, float)` membership uses
    # equality, so a metaclass __eq__ returning True let foreign
    # objects alias the group array, a pair, arr18, and the double
    # fields (via __float__). Identity checks refuse them.
    class Meta(type):
        def __eq__(cls, other):
            return True

    class EvilSeq(metaclass=Meta):
        def __len__(self):
            return 1

        def __getitem__(self, index):
            return (0, 16)

    class EvilPair(metaclass=Meta):
        def __len__(self):
            return 2

        def __iter__(self):
            return iter((0, 16))

    class EvilArr(metaclass=Meta):
        def __len__(self):
            return 1

        def __getitem__(self, index):
            return 7

    class EvilNum(metaclass=Meta):
        def __float__(self):
            return 2.5

    cases = [
        (_obj(count=1), EvilSeq()),
        (_obj(count=1), [EvilPair()]),
        (_obj(flag_a90=0, count=2, af8=2.5, af0=0,
              arr18=EvilArr()), [(0, 8), (8, 16)]),
        (_obj(flag_a90=0, count=2, af8=EvilNum()), [(0, 8), (8, 16)]),
        (_obj(max_score=EvilNum()), []),
    ]
    for obj, groups in cases:
        try:
            format_group_report(obj, groups)
        except ValueError:
            pass
        else:
            raise AssertionError("metaclass-eq alias not refused")
    # Exact shapes still render.
    assert format_group_report(_obj(count=1), [(0, 16)]) == \
        "files[2] max score 0.00"
    assert format_group_report(
        _obj(flag_a90=0, count=2, af8=2, af0=0, arr18=(7,)),
        [(0, 8), (8, 16)]).startswith(
            "base level 0 level multiplier 2.00 max bytes base 7 ")


def test_snprintf_1000_byte_cap_and_group_loop_break():
    # The binary uses a 1000-byte (0x3e8) NUL-terminated buffer (999 visible
    # bytes). At 0x5f6c3d5..0x5f6c3d8 (cmp %r15d,%eax; jge 5f6c3e6), a group
    # "%d " line with len >= 1000 - ebp breaks out without advancing ebp;
    # ebp -= 1 then drops the prior trailing space and "] max score %.2f"
    # is truncated into the remaining 1000 - ebp bytes.
    groups200 = [(0, 10000 * 8)] * 200  # each renders as "10000 " (6 bytes)
    out = format_group_report(_obj(count=200, max_score=1.5), groups200)
    # 6 ("files[") + 165 * 6 = 996; 166th group has len 6 >= rem 4 -> break,
    # ebp -= 1 -> 995, "] max score 1.50" writes 4 chars (rem 5 - 1) = "] ma".
    assert len(out) == 999
    assert out == "files[" + "10000 " * 164 + "10000] ma"

    # Compaction suffix truncated cleanly at 999 bytes when edi < 1000:
    # 6 + 161 * 6 = 972 -> strip -> 971; "] max score 1.50" (16) -> edi = 987;
    # rem = 13 -> 12 bytes of " (5 files need compaction)" = " (5 files ne".
    groups161 = [(0, 10000 * 8)] * 161
    out2 = format_group_report(_obj(count=161, max_score=1.5, b38=5), groups161)
    assert len(out2) == 999
    assert out2 == "files[" + "10000 " * 160 + "10000] max score 1.50 (5 files ne"

    # Exact boundary: ebp (971 after strip) + score_len (29) == 1000 ->
    # remaining size 0 is a legal no-write __snprintf_chk(buf + 1000, 0, ...)
    # call, leaving the 999-byte truncated buffer intact instead of raising.
    exact_out = format_group_report(
        _obj(count=161, max_score=12345678901234.5, b38=5), groups161
    )
    assert len(exact_out) == 999
    assert exact_out == "files[" + "10000 " * 160 + "10000] max score 12345678901234.5"

    # When need != 0 and ebp + len(max_score_line) > 1000, the native
    # sub %rdi,%rbx at 0x5f6c474 underflows size_t -> refused with ValueError.
    try:
        format_group_report(_obj(count=200, max_score=1.5, b38=5), groups200)
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError on compaction buffer underflow")


def main():
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for test in tests:
        test()
    print(f"{len(tests)} tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
