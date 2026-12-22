"""Tests for tools/record_init_515b0_115.py.

Each test drives the initializer model end to end and checks the
observable initial field values, not only constants. Run directly:
every test_* function is invoked by the packet checker (pytest is
not installed on this VM).
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from record_init_515b0_115 import (  # noqa: E402
    GAPS, MIN_SIZE, SCALAR_WRITES, ZERO_BLOCKS, Record,
    established_offsets,
)


def _fresh():
    record = Record(base=0x100000)
    assert record.init() is None
    return record


def test_self_pointers_point_at_own_fields():
    record = _fresh()
    for field, target in ((0x08, 0x18), (0x28, 0x38), (0xB0, 0xA0),
                          (0xB8, 0xA0), (0x138, 0x148), (0x160, 0x170)):
        assert record.read(field, 8) == record.base + target


def test_scalar_zero_fields():
    record = _fresh()
    for offset, width, value in SCALAR_WRITES:
        if value == 0:
            assert record.read(offset, width) == 0


def test_zero_blocks_are_all_zero():
    record = _fresh()
    for base in ZERO_BLOCKS:
        assert record.read(base, 16) == 0


def test_short_string_triples_read_empty():
    record = _fresh()
    for at, buf in ((0x08, 0x18), (0x28, 0x38), (0x138, 0x148)):
        pointer, size, first = record.short_string(at)
        assert pointer == record.base + buf
        assert size == 0
        assert first == 0


def test_empty_range_pairs():
    record = _fresh()
    assert record.read(0xB0, 8) == record.read(0xB8, 8)
    assert record.read(0xB0, 8) == record.base + 0xA0
    assert record.read(0x160, 8) == record.base + 0x170
    assert record.read(0x168, 8) == 0
    assert record.mem[0x170] == 0


def test_gaps_are_never_claimed():
    established = set(established_offsets())
    for start, end in GAPS:
        for offset in range(start, end):
            assert offset not in established
            assert not _fresh().is_established(offset)


def test_init_restores_dirtied_established_fields():
    record = _fresh()
    for offset in established_offsets():
        record.mem[offset] = 0xFF
    record.init()
    for offset in established_offsets():
        assert record.mem[offset] != 0xFF


def test_init_leaves_gap_bytes_untouched():
    record = Record(base=0x100000)
    for start, end in GAPS:
        for offset in range(start, end):
            record.mem[offset] = 0xAB
    record.init()
    for start, end in GAPS:
        for offset in range(start, end):
            assert record.mem[offset] == 0xAB


def test_minimum_size_covers_highest_write():
    assert MIN_SIZE == 0x171
    assert max(established_offsets()) == 0x170


def test_base_pointer_read_at_qword_width():
    record = Record(base=(1 << 64) + 0x100000)
    assert record.base == 0x100000
    assert record.init() is None
    assert record.short_string(0x08) == (0x100018, 0, 0)
    assert Record(base=-1).base == (1 << 64) - 1
    try:
        Record(base=True)
    except ValueError:
        pass
    else:
        raise AssertionError("bool base accepted")


def test_init_writes_no_other_offsets():
    record = _fresh()
    assert set(record.mem) == set(established_offsets())


def test_base_near_top_of_address_space_wraps():
    # Stored self-pointer wraps to a small qword; recovering its
    # buffer offset subtracts at qword width too.
    record = Record(base=-1)
    record.init()
    assert record.short_string(0x08) == (0x17, 0, 0)
    record = Record(base=(1 << 64) - 0x10)
    record.init()
    assert record.short_string(0x08) == (0x8, 0, 0)


def test_exact_base_mem_and_read_shapes_refuse():
    class EvilInt(int):
        def __and__(self, other):
            return 0x100000

    class LyingDict(dict):
        pass

    for bad_base in (EvilInt(0x100000), 1.5, "0x100000"):
        try:
            Record(base=bad_base)
        except ValueError:
            pass
        else:
            raise AssertionError("malformed base accepted: %r" % (bad_base,))
    record = _fresh()
    for offset, width in ((1.0, 8), (True, 8), (-1, 8), (0, 0), (0, -1),
                          (0, 1.5), (0, True)):
        try:
            record.read(offset, width)
        except ValueError:
            pass
        else:
            raise AssertionError("malformed read accepted: %r" % ((offset, width),))
    try:
        record.is_established(8.0)
    except ValueError:
        pass
    else:
        raise AssertionError("float offset spelled an established byte")
    record = Record(base=0x100000)
    record.mem = LyingDict()
    try:
        record.init()
    except ValueError:
        pass
    else:
        raise AssertionError("lying mem dict accepted")
    record = Record(base=0x100000)
    record.mem[0x04] = 0x100
    try:
        record.init()
    except ValueError:
        pass
    else:
        raise AssertionError("wide mem byte accepted")
    assert record.mem == {0x04: 0x100}, "refused init wrote nothing"
    record = _fresh()
    record.base = 1.5
    try:
        record.read(0x08, 8)
    except ValueError:
        pass
    else:
        raise AssertionError("mutated float base accepted")

def _mutated_table_refused(entry, label):
    saved = SCALAR_WRITES[1]
    SCALAR_WRITES[1] = entry
    try:
        record = Record(base=0x100000)
        try:
            record.init()
        except ValueError:
            pass
        else:
            raise AssertionError(label + " accepted")
        assert record.mem == {}, label + ": refused init wrote bytes"
    finally:
        SCALAR_WRITES[1] = saved


class _LyingSelf(tuple):
    def __getitem__(self, index):
        return ("self", 0x999)[index]


_mutated_table_refused((0x08, 8, _LyingSelf(("self", 0x18))), "lying self pair")
_mutated_table_refused((0x08, 8, ("self", 1.5)), "float self target")
_mutated_table_refused((0x08, -1, 0), "negative width")
_mutated_table_refused((True, 8, 0), "bool offset")
_mutated_table_refused((0x08, 4, 1 << 40), "value wider than field")



def test_exploding_repr_base_refused_with_static_message():
    class ExplodingRepr:
        def __repr__(self):
            raise RuntimeError("boom")

    class ExplodingInt(int):
        def __repr__(self):
            raise RuntimeError("boom")

    for bad_base in (ExplodingRepr(), ExplodingInt(0x100000)):
        try:
            Record(base=bad_base)
        except ValueError as exc:
            assert str(exc) == "base is not a qword pointer"
        else:
            raise AssertionError("exploding-repr base accepted")
    # A base mutated after construction is re-read by
    # _check_state; the refusal must stay a static ValueError
    # and write nothing.
    record = Record(base=0x100000)
    record.base = ExplodingRepr()
    try:
        record.init()
    except ValueError as exc:
        assert str(exc) == "base is not a qword pointer"
    else:
        raise AssertionError("mutated exploding-repr base accepted")
    assert record.mem == {}, "refused init wrote bytes"
