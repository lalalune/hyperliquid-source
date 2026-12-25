"""Model tests for the node #115 tag-3 and tag-4 inner queries
(RE-001-tag3-tag4-queries-1af0-1e40-115).

Run directly (pytest is not installed on this VM):
    python3 tests/test_tag3_tag4_queries_1af0_1e40_115.py
or through the packet's verify.py, which imports every test_*
function here and runs it. Expectations are target-grounded: the
ULEB128 width boundaries, the flag-bit setter's changed flag, the
gate's three skip conditions and throttle cadence, the chain
walk's first-mismatch / thirteenth-link rule (one link deeper
than the tag-5/tag-6 twins), the exact tag-3 and tag-4 message
and frame byte layouts, the two queries differing in tag byte
and payload, and the zero-out path.
"""

import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.tag3_tag4_queries_1af0_1e40_115 import (
    WALKER, LengthError, Obj, build_message_tag3,
    build_message_tag4, frame, gate, limit_check, pick_handler,
    set_bit, tag3_query, tag4_query, uleb128, zero_out_record,
)


def _obj(**over):
    kw = dict(chain_head=[WALKER] * 13, limit8=10, limit10=1,
              flags18=0, target="target", slot20=lambda: 5)
    kw.update(over)
    return Obj(**kw)


def _decode_uleb128(data):
    value = 0
    shift = 0
    for i, byte in enumerate(data):
        value |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            return value, i + 1
    raise AssertionError("unterminated varint")


def test_uleb128_width_boundaries():
    # The leaf receives a dword in ESI even though the slice length
    # stored beside the pointer is a qword.
    assert uleb128(1 << 32) == b"\x00"
    assert uleb128(-1) == b"\xff\xff\xff\xff\x0f"
    assert uleb128((1 << 32) + 128) == b"\x80\x01"
    assert uleb128(0x7F) == b"\x7f"
    assert uleb128(0x80) == b"\x80\x01"
    assert uleb128(0x3FFF) == b"\xff\x7f"
    assert uleb128(0x4000) == b"\x80\x80\x01"
    assert uleb128(0x1FFFFF) == b"\xff\xff\x7f"
    assert uleb128(0x200000) == b"\x80\x80\x80\x01"
    assert uleb128(0xFFFFFFF) == b"\xff\xff\xff\x7f"
    assert uleb128(0x10000000) == b"\x80\x80\x80\x80\x01"
    for n in (0, 1, 0x7F, 0x80, 0x3FFF, 0x4000, 0x1FFFFF, 0x200000,
              0xFFFFFFF, 0x10000000, 0xFFFFFFFF):
        value, used = _decode_uleb128(uleb128(n))
        assert value == n and used == len(uleb128(n))


def test_set_bit_reports_change():
    mask, changed = set_bit(0, 1)
    assert (mask, changed) == (0x02, 1)
    mask, changed = set_bit(mask, 1)
    assert (mask, changed) == (0x02, 0)
    mask, changed = set_bit(mask, 2)
    assert (mask, changed) == (0x06, 1)
    mask, changed = set_bit(mask, 3)
    assert (mask, changed) == (0x0E, 1)


def test_limit_check_direction():
    assert limit_check(_obj(limit8=10, slot20=lambda: 11)) == 1
    assert limit_check(_obj(limit8=10, slot20=lambda: 10)) == 0
    assert limit_check(_obj(limit8=10, slot20=lambda: 9)) == 0


def test_gate_skips_when_limit_exceeded():
    obj = _obj(limit8=10, slot20=lambda: 11, limit10=1)
    assert gate(obj, 3) is False
    assert gate(obj, 4) is False
    assert obj.counter30 == 0


def test_gate_flag_masks_per_tag():
    # Tag 3 selects mask 0x02, tag 4 selects mask 0x01 (the
    # gate's jump table at 0x97c5f4).
    assert gate(_obj(flags18=0x02, limit10=1), 3) is False
    assert gate(_obj(flags18=0x01, limit10=1), 3) is True
    assert gate(_obj(flags18=0x01, limit10=1), 4) is False
    assert gate(_obj(flags18=0x02, limit10=1), 4) is True
    for tag, mask in ((5, 0x04), (6, 0x08), (13, 0x10)):
        assert gate(_obj(flags18=mask, limit10=1), tag) is False
        assert gate(_obj(flags18=0, limit10=1), tag) is True


def test_gate_throttle_cadence():
    obj = _obj(limit10=3)
    assert gate(obj, 3) is False
    assert obj.counter30 == 1
    assert gate(obj, 3) is False
    assert obj.counter30 == 2
    assert gate(obj, 3) is True
    assert obj.counter30 == 0
    assert gate(obj, 4) is False
    assert obj.counter30 == 1


def test_walk_first_mismatch_and_thirteenth_link():
    assert pick_handler([0x1111] + [WALKER] * 12) == 0
    assert pick_handler([WALKER, WALKER, 0x2222] + [WALKER] * 10) == 2
    assert pick_handler([WALKER] * 11 + [0x3333, WALKER]) == 11
    assert pick_handler([WALKER] * 13) == 12
    # The walk needs thirteen reachable links: twelve is not
    # enough for these queries (the twins need twelve).
    try:
        pick_handler([WALKER] * 12)
    except ValueError:
        pass
    else:
        raise AssertionError("walk with 12 links must fail")


def test_tag3_message_layout():
    msg = build_message_tag3((b"HELLO", 5))
    assert msg[:8] == struct.pack("<Q", 0x02)
    assert msg[8:] == uleb128(5) + b"HELLO"
    # A 128-byte payload crosses the one-byte varint boundary.
    big = build_message_tag3((b"x" * 300, 300))
    assert big[:8] == struct.pack("<Q", 0x02)
    assert big[8:10] == uleb128(300)
    assert big[10:] == b"x" * 300
    # A zero-length pair still appends the varint zero byte and
    # no data: the binary appends unconditionally.
    assert build_message_tag3((b"", 0)) == struct.pack("<Q", 0x02) + b"\x00"


def test_tag4_message_layout():
    msg = build_message_tag4(0xAABBCCDD, (b"HELLO", 5))
    assert msg[:8] == struct.pack("<Q", 0x0C)
    assert msg[8:12] == struct.pack("<I", 0xAABBCCDD)
    assert msg[12:] == uleb128(5) + b"HELLO"
    big = build_message_tag4(0, (b"y" * 200, 200))
    assert big[:8] == struct.pack("<Q", 0x0C)
    assert big[8:12] == struct.pack("<I", 0)
    assert big[12:14] == uleb128(200)
    assert big[14:] == b"y" * 200
    assert build_message_tag4(7, (b"", 0)) == (
        struct.pack("<Q", 0x0C) + struct.pack("<I", 7) + b"\x00")


def test_message_length_guard():
    from tools.tag3_tag4_queries_1af0_1e40_115 import (
        MAX_STRING, check_append_room)
    # Exactly at the boundary: remaining capacity equals the
    # needed length, so the binary's `<=` guard throws.
    try:
        check_append_room(MAX_STRING - 8, 8)
    except LengthError as err:
        assert str(err) == "basic_string::append"
    else:
        raise AssertionError("boundary append must raise")
    check_append_room(MAX_STRING - 9, 8)
    check_append_room(0, 8)
    try:
        build_message_tag3((b"x" * 10, 0x3FFFFFFFFFFFFFFF))
    except ValueError:
        pass
    else:
        raise AssertionError("oversize pair must raise")


def test_frame_layout():
    framed = frame(0x1122334455667788, 3, b"MSG")
    assert framed == (struct.pack("<Q", 0x1122334455667788)
                      + b"\x03" + struct.pack("<I", 3) + b"MSG")
    framed4 = frame(0x1122334455667788, 4, b"MSG")
    assert framed4[8] == 4
    assert framed4[:8] == framed[:8] and framed4[9:] == framed[9:]


def test_queries_differ_in_tag_and_payload():
    seen = []

    def handler(index):
        seen.append(index)
        return 0x99

    def deliver(out, target, framed):
        out.update({"u32": 1, "u16": 2, "qword": 3})

    out3, framed3 = tag3_query(_obj(), (b"A", 1),
                               handler=handler, deliver=deliver)
    out4, framed4 = tag4_query(_obj(), lambda: 0x1234, (b"A", 1),
                               handler=handler, deliver=deliver)
    assert seen == [12, 12]
    assert out3 == out4 == {"u32": 1, "u16": 2, "qword": 3}
    assert framed3[8] == 3 and framed4[8] == 4
    assert framed3[9:13] == struct.pack(
        "<I", len(build_message_tag3((b"A", 1))))
    assert framed4[9:13] == struct.pack(
        "<I", len(build_message_tag4(0x1234, (b"A", 1))))
    # Same handler return and tag-3's shorter message.
    assert framed3[:8] == framed4[:8]
    assert len(framed4) - len(framed3) == 4


def test_zero_out_path_skips_everything():
    calls = []

    def handler(index):
        calls.append(index)
        return 0

    def deliver(out, target, framed):
        calls.append("deliver")

    out, framed = tag3_query(_obj(flags18=0x02), (b"A", 1),
                             handler=handler, deliver=deliver)
    assert out == {"u32": 0, "u16": 0, "qword": 0}
    assert framed is None
    out, framed = tag4_query(_obj(flags18=0x01), lambda: 0,
                             (b"A", 1), handler=handler,
                             deliver=deliver)
    assert out == {"u32": 0, "u16": 0, "qword": 0}
    assert framed is None
    assert calls == []


def test_end_to_end_first_mismatch_handler():
    seen = {}

    def handler(index):
        seen["index"] = index
        return 0xDEADBEEFCAFEBABE

    def deliver(out, target, framed):
        seen["target"] = target
        seen["frame"] = framed
        out.update({"u32": 0x11111111, "u16": 0x2222,
                    "qword": 0x3333333333333333})

    links = [WALKER, WALKER, 0x7777] + [WALKER] * 10
    obj = _obj(chain_head=links, limit10=1)
    out, framed = tag3_query(obj, (b"AB", 2),
                             handler=handler, deliver=deliver)
    assert seen["index"] == 2
    assert seen["target"] == "target"
    message = build_message_tag3((b"AB", 2))
    assert framed == frame(0xDEADBEEFCAFEBABE, 3, message)
    assert seen["frame"] == framed
    assert out == {"u32": 0x11111111, "u16": 0x2222,
                   "qword": 0x3333333333333333}

    seen.clear()
    obj = _obj(chain_head=links, limit10=1)
    out, framed = tag4_query(obj, lambda: 0xAABBCCDD, (b"C", 1),
                             handler=handler, deliver=deliver)
    assert seen["index"] == 2
    message = build_message_tag4(0xAABBCCDD, (b"C", 1))
    assert framed == frame(0xDEADBEEFCAFEBABE, 4, message)
    assert out == {"u32": 0x11111111, "u16": 0x2222,
                   "qword": 0x3333333333333333}


def test_zero_out_record_shape():
    assert zero_out_record() == {"u32": 0, "u16": 0, "qword": 0}


def test_negative_pair_length_rejected():
    # The pair length is the qword beside the data pointer; it
    # cannot be negative. Before the guard, length=-1 slipped
    # past the exceeds-data check, encoded as ULEB128(0xffffffff)
    # and appended data[:-1] -- silently dropping the last byte.
    for build in (lambda: build_message_tag3((b"AB", -1)),
                  lambda: build_message_tag4(0, (b"AB", -1))):
        try:
            build()
        except ValueError:
            pass
        else:
            raise AssertionError("negative pair length accepted")


def test_limit_check_reads_qword_width():
    assert limit_check(_obj(limit8=2 ** 64 + 5,
                            slot20=lambda: 10)) == 1
    assert limit_check(_obj(limit8=10,
                            slot20=lambda: 2 ** 64 + 5)) == 0
    for obj in (_obj(limit8=True), _obj(slot20=lambda: True)):
        try:
            limit_check(obj)
        except ValueError:
            pass
        else:
            raise AssertionError("bool limit field accepted")


def test_gate_counter_and_limit_read_qword_width():
    obj = _obj(limit10=2 ** 64)
    assert gate(obj, 3) is True
    assert obj.counter30 == 0
    obj = _obj(limit10=1)
    obj.counter30 = 2 ** 64 - 1
    assert gate(obj, 4) is False
    assert obj.counter30 == 0
    obj = _obj(flags18=2 ** 64 + 0x02, limit10=1)
    assert gate(obj, 3) is False
    assert obj.counter30 == 0
    for obj in (_obj(flags18=True), _obj(limit10=True)):
        try:
            gate(obj, 3)
        except ValueError:
            pass
        else:
            raise AssertionError("bool gate field accepted")
        assert obj.counter30 == 0


def test_pick_handler_reads_slot_qwords():
    assert pick_handler([2 ** 64 + WALKER] + [WALKER] * 11
                        + ["bogus"]) == 12
    assert pick_handler([WALKER, 2 ** 64 + 0x2222]
                        + [WALKER] * 11) == 1
    try:
        pick_handler([True] + [WALKER] * 12)
    except ValueError:
        pass
    else:
        raise AssertionError("bool handler slot accepted")


def test_set_bit_and_uleb128_read_native_width():
    assert set_bit(2 ** 64, 1) == (0x02, 1)
    assert set_bit(2 ** 64 + 0x02, 1) == (0x02, 0)
    assert uleb128(2 ** 32 + 5) == b"\x05"
    for bad in (lambda: set_bit(True, 1), lambda: set_bit(0, True),
                lambda: set_bit(0, -1), lambda: uleb128(True)):
        try:
            bad()
        except ValueError:
            pass
        else:
            raise AssertionError("bool/negative field accepted")


def test_build_and_frame_reject_bool_fields():
    assert build_message_tag4(2 ** 64 + 7, (b"", 0)) == \
        build_message_tag4(7, (b"", 0))
    assert frame(2 ** 64 + 0x99, 0x100 + 3, b"MSG") == frame(
        0x99, 3, b"MSG")
    for bad in (lambda: build_message_tag3((b"AB", True)),
                lambda: build_message_tag4(True, (b"", 0)),
                lambda: build_message_tag4(0, (b"AB", True)),
                lambda: frame(True, 3, b"MSG"),
                lambda: frame(0x99, True, b"MSG")):
        try:
            bad()
        except ValueError:
            pass
        else:
            raise AssertionError("bool field accepted")




def test_gate_byte_width_and_set_bit_mod_64():
    # 0x61b1949 movzbl reads only low byte of tag; 0x61b18ba bts masks bit mod 64.
    for wide_tag, flag_bit in ((0x100 + 3, 0x02), (0x100 + 4, 0x01), (0x200 + 13, 0x10)):
        obj = _obj(flags18=flag_bit, limit10=1)
        assert gate(obj, wide_tag) is False
        assert obj.counter30 == 0
    assert set_bit(0, 64) == (1, 1)
    assert set_bit(1, 64) == (1, 0)
    assert set_bit(0, 67) == (1 << 3, 1)


if __name__ == "__main__":
    passed = 0
    for name in sorted(dir()):
        if name.startswith("test_"):
            globals()[name]()
            passed += 1
    print("model tests passed: %d" % passed)


def test_exact_obj_pair_link_and_callee_shapes():
    for build in (lambda: build_message_tag3([b"AB", 2]),
                  lambda: build_message_tag3((b"AB", 2, 3)),
                  lambda: build_message_tag3(([65, 66], 2)),
                  lambda: build_message_tag4(0, ("AB", 2)),
                  lambda: frame(0x99, 3, "MSG"),
                  lambda: pick_handler(bytes(13)),
                  lambda: gate(_obj(), 3.0),
                  lambda: limit_check(object())):
        try:
            build()
        except ValueError:
            pass
        else:
            raise AssertionError("malformed operand accepted")
    # A malformed pair/callee refuses before the handler runs.
    calls = []
    for query in (lambda: tag3_query(
                      _obj(), ("AB", 2),
                      handler=lambda i: calls.append(i) or 0,
                      deliver=lambda *a: None),
                  lambda: tag4_query(
                      _obj(), None, (b"A", 1),
                      handler=lambda i: calls.append(i) or 0,
                      deliver=lambda *a: None)):
        try:
            query()
        except ValueError:
            pass
        else:
            raise AssertionError("malformed query operand accepted")
    assert calls == []
    # The zero-out arm still never reads handler/deliver.
    out, framed = tag3_query(_obj(flags18=0x02), (b"A", 1))
    assert framed is None and out == {"u32": 0, "u16": 0, "qword": 0}



def test_append_room_lengths_must_be_exact_nonnegative():
    from tools.tag3_tag4_queries_1af0_1e40_115 import check_append_room
    # Bool/float/negative length spellings passed the guard and a
    # string crashed raw; exact lengths keep the pinned boundary.
    for bad in ((True, 8), (0, True), (1.5, 8), (0, 8.0),
                (-1, 8), (0, -1), ("0", 8), (0, "8")):
        try:
            check_append_room(*bad)
        except ValueError:
            pass
        else:
            raise AssertionError("malformed append length accepted: %r" % (bad,))
    check_append_room(0, 8)
    check_append_room(0, 0)
