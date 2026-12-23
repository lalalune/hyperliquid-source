"""Tests for the node #115 chain-dispatch notifier model
(tools/chain_dispatch_notifier_1bca30_115.py).

Every expectation is target-grounded: the varint vectors follow the
0x61bd410 branches, the walk selections follow the comparison chains
in 0x61bca30 and 0x5d4d490, and the message/frame bytes follow the
append sequences in 0x61bca30 and 0x61b1260.  Run without pytest:
python3 -c "import importlib.util; ..." or via the packet verify.py.
"""

import sys
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools import chain_dispatch_notifier_1bca30_115 as m
from tools.chain_dispatch_notifier_1bca30_115 import (
    EXPECTED_SLOT, LengthError_, append_checked, build_frame,
    build_message, caller_once, dispatch, uleb128_encode,
    walk_chain, walk_expected)

OTHER = 0x61B1260
THIRD = 0x5D527A0


def test_uleb128_single_byte():
    assert uleb128_encode(0) == b"\x00"
    assert uleb128_encode(0x7F) == b"\x7f"


def test_uleb128_two_bytes():
    assert uleb128_encode(0x80) == b"\x80\x01"
    assert uleb128_encode(0x3FFF) == b"\xff\x7f"


def test_uleb128_three_bytes():
    assert uleb128_encode(0x4000) == b"\x80\x80\x01"
    assert uleb128_encode(0x1FFFFF) == b"\xff\xff\x7f"


def test_uleb128_four_bytes():
    assert uleb128_encode(0x200000) == b"\x80\x80\x80\x01"
    assert uleb128_encode(0xFFFFFFF) == b"\xff\xff\xff\x7f"


def test_uleb128_five_bytes():
    assert uleb128_encode(0x10000000) == b"\x80\x80\x80\x80\x01"
    assert uleb128_encode(0xFFFFFFFF) == b"\xff\xff\xff\xff\x0f"
    try:
        uleb128_encode(0x100000000)
    except ValueError:
        pass
    else:
        raise AssertionError("u32 overflow accepted")


def test_walk_chain_homogeneous_selects_fifth():
    slots = [EXPECTED_SLOT] * 5
    assert walk_chain(slots) == 4


def test_walk_chain_mismatch_at_head():
    assert walk_chain([OTHER] + [EXPECTED_SLOT] * 4) == 0


def test_walk_chain_mismatch_at_each_link():
    base = [EXPECTED_SLOT] * 5
    for k in (1, 2, 3):
        slots = list(base)
        slots[k] = THIRD
        assert walk_chain(slots) == k


def test_walk_chain_short_chain_rejected():
    try:
        walk_chain([EXPECTED_SLOT] * 4)
    except ValueError:
        pass
    else:
        raise AssertionError("short chain accepted")


def test_walk_expected_homogeneous_selects_ninth():
    assert walk_expected([EXPECTED_SLOT] * 9) == 8


def test_walk_expected_mismatch_positions():
    for k in (0, 1, 4, 7):
        slots = [EXPECTED_SLOT] * 9
        slots[k] = OTHER
        assert walk_expected(slots) == k


def test_build_message_bytes():
    assert build_message(b"AB") == (
        b"\x02AB\x08\x00\x00\x00\x01\x00\x00\x00")
    assert build_message(b"") == b"\x00\x08\x00\x00\x00\x01\x00\x00\x00"
    tag = b"x" * 0x80
    assert build_message(tag)[:2] == b"\x80\x01"
    assert build_message(tag)[2:2 + 0x80] == tag


def test_build_frame_bytes():
    message = build_message(b"AB")
    frame = build_frame(0x1122334455667788, 1, message)
    assert frame[:8] == (0x1122334455667788).to_bytes(8, "little")
    assert frame[8] == 1
    assert frame[9:13] == len(message).to_bytes(4, "little")
    assert frame[13:] == message


def test_length_guard_boundary():
    assert append_checked(0x3FFFFFFFFFFFFFFB, 4) == 0x3FFFFFFFFFFFFFFF
    try:
        append_checked(0x3FFFFFFFFFFFFFFC, 4)
    except LengthError_:
        pass
    else:
        raise AssertionError("length guard did not fire")


def test_dispatch_end_to_end():
    slots = [EXPECTED_SLOT] * 5
    trace = dispatch(slots, b"AB", 0x1122334455667788, "owner", "target")
    kinds = [t[0] for t in trace]
    assert kinds == ["select", "message", "frame", "deliver",
                     "free", "free", "return"]
    assert trace[0] == ("select", 4, EXPECTED_SLOT)
    assert trace[3][1] == "owner" and trace[3][2] == "target"
    assert trace[3][3]["data"] == trace[2][1]
    assert trace[6] == ("return", "owner")


def test_caller_skips_notify_when_slot_present():
    trace = caller_once(True, [EXPECTED_SLOT] * 5, b"AB", 1,
                        "owner", "target")
    assert trace[0] == ("header_write", "owner", (11, 0, 0))
    assert all(t[0] != "select" for t in trace)


def test_caller_builds_then_notifies_when_slot_null():
    trace = caller_once(False, [EXPECTED_SLOT] * 5, b"AB", 1,
                        "owner", "target")
    assert trace[0] == ("construct_subobject", 0x30)
    assert trace[2] == ("flag_byte", 1)
    assert any(t[0] == "select" for t in trace)
    assert trace[-1] == ("call_60d52f0",)


def test_walk_chain_slot_qword_width():
    slots = [EXPECTED_SLOT + (1 << 64)] + [EXPECTED_SLOT] * 4
    assert walk_chain(slots) == 4
    slots[2] = EXPECTED_SLOT + (1 << 65)
    assert walk_chain(slots) == 4
    assert walk_chain([EXPECTED_SLOT] * 5,
                      expected=EXPECTED_SLOT + (1 << 64)) == 4


def test_walk_expected_slot_qword_width():
    slots = [EXPECTED_SLOT + (1 << 64)] * 9
    assert walk_expected(slots) == 8


def test_build_frame_native_width():
    frame = build_frame(1 << 64, 0x101, b"")
    assert frame[:8] == (0).to_bytes(8, "little")
    assert frame[8] == 1
    frame = build_frame(-1, 0x100, b"")
    assert frame[:8] == (0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")
    assert frame[8] == 0


def test_dispatch_trace_records_qword_slot():
    slots = [EXPECTED_SLOT + (1 << 64)] * 5
    trace = dispatch(slots, b"AB", 1, "owner", "target")
    assert trace[0] == ("select", 4, EXPECTED_SLOT)


def test_slot_exact_integer_guard():
    for bad in (True, 1.0, "slot"):
        try:
            walk_chain([bad] + [EXPECTED_SLOT] * 4)
        except ValueError:
            pass
        else:
            raise AssertionError("non-integer slot accepted")


def test_walk_stops_at_selected_slot_and_dispatch_uses_saved_value():
    class Links:
        def __init__(self, last):
            self.last = last
            self.reads = []

        def __len__(self):
            return self.last + 1

        def __getitem__(self, index):
            assert index == len(self.reads) <= self.last
            self.reads.append(index)
            return (1 << 64) + (OTHER if index == self.last else EXPECTED_SLOT)

    # Each mismatch calls/jumps through the register already loaded.
    # Equal prefixes of length four/eight need one more slot.
    for walk, limit in ((walk_chain, 4), (walk_expected, 8)):
        for k in range(limit + 1):
            links = Links(k)
            assert walk(links) == k
            assert links.reads == list(range(k + 1))
            if walk is walk_chain:
                links = Links(k)
                assert dispatch(links, b"", 0, None, None)[0] == ("select", k, OTHER)
                assert links.reads == list(range(k + 1))
        assert walk([OTHER, None] + [EXPECTED_SLOT] * limit) == 0
        for tail in ([], [None]):
            try:
                walk([EXPECTED_SLOT] * limit + tail)
            except ValueError:
                continue
            raise AssertionError("inaccessible final link accepted")


def test_prefix_width_and_full_length_guard():
    # Synthetic lengths check register widths without allocating huge strings.
    # The buffer gate refuses them (bytes subclasses), so bypass it here.
    with mock.patch("tools.chain_dispatch_notifier_1bca30_115._bytes_like",
                    lambda value, name: value):
        _check_synthetic_lengths()


def _check_synthetic_lengths():
    class Long(bytes):
        def __len__(self):
            return (1 << 32) + 128

    assert build_message(Long(b"t"))[:3] == b"\x80\x01t"
    assert build_frame(0, 1, Long(b"m"))[9:] == b"\x80\x00\x00\x00m"

    class Oversize(bytes):
        def __len__(self):
            return 0x3FFFFFFFFFFFFFFF

    for build in (build_message, lambda msg: build_frame(0, 1, msg)):
        try:
            build(Oversize())
        except LengthError_:
            continue
        raise AssertionError("narrowed append guard")


def test_append_guard_reads_size_t_qwords():
    # Negative spellings wrap to huge size_t values and trip the
    # guard instead of returning a negative size.
    for size, add in ((-10, 4), (0, -1), (-1, 0)):
        try:
            append_checked(size, add)
        except LengthError_:
            pass
        else:
            raise AssertionError("negative append spelling accepted")
    for bad in (True, 1.0, "4"):
        for size, add in ((bad, 4), (0, bad)):
            try:
                append_checked(size, add)
            except ValueError:
                pass
            else:
                raise AssertionError("non-integer append spelling accepted")
    assert append_checked(0, 4) == 4


def test_uleb128_refuses_bool_spelling():
    for bad in (True, 1.0, "1"):
        try:
            uleb128_encode(bad)
        except ValueError:
            pass
        else:
            raise AssertionError("non-integer uleb128 spelling accepted")


def test_exact_bool_and_byte_operands():
    # A truthy non-bool spelled a present slot (and 0 a null one)
    # without being either; str/list tags and messages crashed raw
    # in the join; a bytes/dict chain was read as byte values/keys.
    for bad in (1, 0, "present", None):
        try:
            caller_once(bad, [EXPECTED_SLOT] * 5, b"AB", 1,
                        "owner", "target")
        except ValueError:
            pass
        else:
            raise AssertionError("non-bool slot_present accepted")
    for build in (lambda: build_message("AB"),
                  lambda: build_message([65, 66]),
                  lambda: build_frame(0, 1, "msg"),
                  lambda: build_frame(0, 1, [1, 2])):
        try:
            build()
        except ValueError:
            pass
        else:
            raise AssertionError("non-bytes operand accepted")
    class EvilBytes(bytes):
        pass

    class EvilDict(dict):
        pass

    for slots in (bytes([0x90] * 5), EvilBytes(b"\x01\x02\x03\x04\x05"),
                  memoryview(b"\x01\x02\x03\x04\x05"),
                  {i: OTHER for i in range(5)},
                  EvilDict({i: OTHER for i in range(5)}),
                  "slots"):
        try:
            walk_chain(slots)
        except ValueError:
            pass
        else:
            raise AssertionError("foreign chain spelling accepted")
    # A byte memoryview is the same tag; a wider one is not.
    assert build_message(memoryview(b"AB")) == build_message(b"AB")
    import array
    try:
        build_message(memoryview(array.array("H", [0x4241])))
    except ValueError:
        pass
    else:
        raise AssertionError("wide memoryview tag accepted")

def test_tag_message_refuse_subclass_spellings():
    # A bytes subclass spelling its length through __len__ made
    # the varint/LE32 length prefix name 999 bytes while the join
    # wrote the 2 buffer bytes; a __buffer__ spelling swapped the
    # joined contents. Exact buffers keep building unchanged.
    class LenLie(bytes):
        def __len__(self):
            return 999

    class BufferLie(bytes):
        def __buffer__(self, flags):
            return memoryview(b"999,")

    class BytearrayLie(bytearray):
        def __len__(self):
            return 999

    for build in (lambda: build_message(LenLie(b"AB")),
                  lambda: build_message(BufferLie(b"AB")),
                  lambda: build_message(BytearrayLie(b"AB")),
                  lambda: build_frame(0, 1, LenLie(b"msg")),
                  lambda: build_frame(0, 1, BufferLie(b"msg"))):
        try:
            build()
        except ValueError:
            pass
        else:
            raise AssertionError("subclass spelling accepted")
    assert build_message(bytearray(b"AB")) == build_message(b"AB")
    assert build_frame(0, 1, bytearray(b"msg")) == \
        build_frame(0, 1, b"msg")


def test_chain_refuses_list_tuple_subclass_spellings():
    # A list/tuple subclass spells the chain through
    # __getitem__/__len__: its stored slots are all EXPECTED_SLOT
    # (fifth link selected) while the spelled first slot is OTHER
    # (head selected). Exact containers and the pinned lazy
    # indexable keep walking unchanged.
    class ListLie(list):
        def __getitem__(self, index):
            return OTHER if index == 0 else EXPECTED_SLOT

    class TupleLie(tuple):
        def __getitem__(self, index):
            return OTHER if index == 0 else EXPECTED_SLOT

    class LyingMeta(type):
        def __eq__(cls, other):
            return True

    class EvilList(list, metaclass=LyingMeta):
        def __getitem__(self, index):
            return OTHER if index == 0 else EXPECTED_SLOT

    for slots in (ListLie([EXPECTED_SLOT] * 5),
                  TupleLie([EXPECTED_SLOT] * 5),
                  EvilList([EXPECTED_SLOT] * 5)):
        for walk in (walk_chain, walk_expected):
            try:
                walk(slots)
            except ValueError:
                pass
            else:
                raise AssertionError("subclass chain spelling accepted")
    assert walk_chain([EXPECTED_SLOT] * 5) == 4
    assert walk_chain(tuple([EXPECTED_SLOT] * 5)) == 4
    assert walk_expected([EXPECTED_SLOT] * 9) == 8


def test_deleted_module_fields_refused():
    cases = [
        ("MASK64", lambda: m.append_checked(0, 1)),
        ("MAX_STRING", lambda: m.append_checked(0, 1)),
        ("LengthError_", lambda: m.append_checked(0, 1)),
        ("_qword", lambda: m.append_checked(0, 1)),
        ("_bytes_like", lambda: m.build_message(b"AB")),
        ("uleb128_encode", lambda: m.build_message(b"AB")),
        ("append_checked", lambda: m.build_frame(0, 1, b"msg")),
        ("_select", lambda: m.walk_chain([EXPECTED_SLOT] * 5)),
        ("build_message", lambda: m.dispatch(
            [EXPECTED_SLOT] * 5, b"AB", 1, "owner", "target")),
        ("build_frame", lambda: m.dispatch(
            [EXPECTED_SLOT] * 5, b"AB", 1, "owner", "target")),
        ("dispatch", lambda: m.caller_once(
            False, [EXPECTED_SLOT] * 5, b"AB", 1, "owner", "target")),
    ]
    for field, call in cases:
        saved = getattr(m, field)
        delattr(m, field)
        try:
            try:
                call()
            except ValueError as exc:
                assert "missing field" in str(exc), (field, exc)
            else:
                raise AssertionError("deleted field accepted: %s" % field)
        finally:
            setattr(m, field, saved)


def test_pinned_constants_refused_0245():
    # MAX_STRING=0 falsely length-refused append_checked
    # (0, 1); MASK64=255 masked append size 0x100 to 0;
    # EXPECTED_SLOT=0 still walked against the captured
    # 0x5d4d490 default; TAG_GLOBAL/EXPECTED_GLOBAL=0
    # still spelled the tag/expected globals.
    names = ('MAX_STRING', 'EXPECTED_SLOT', 'TAG_GLOBAL',
             'EXPECTED_GLOBAL', 'MASK64')
    saved = {name: getattr(m, name) for name in names}
    calls = {
        'MAX_STRING': lambda: append_checked(0, 1),
        'EXPECTED_SLOT': lambda: walk_chain([EXPECTED_SLOT] * 5),
        'TAG_GLOBAL': lambda: build_message(b"AB"),
        'EXPECTED_GLOBAL': lambda: walk_expected(
            [EXPECTED_SLOT] * 9),
        'MASK64': lambda: append_checked(0x100, 0),
    }
    try:
        for field in names:
            setattr(m, field, 0 if field != 'MASK64' else 255)
            try:
                calls[field]()
            except ValueError as exc:
                assert 'not the pinned value' in str(exc), field
            else:
                raise AssertionError('tampered %s accepted' % field)
            finally:
                setattr(m, field, saved[field])
    finally:
        for name, value in saved.items():
            setattr(m, name, value)
    assert append_checked(0, 1) == 1
    assert walk_chain([EXPECTED_SLOT] * 5) == 4
    assert build_message(b"AB") == b"\x02AB\x08\x00\x00\x00\x01\x00\x00\x00"
