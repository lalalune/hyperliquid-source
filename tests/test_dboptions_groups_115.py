"""Tests for the DBOptionsConfigurable option-group model (node #115).

Grounding: research/work-items/RE-001-dboptions-groups-115/ — the two
RegisterOptions call sites in DBOptionsConfigurable 0x60a47f0, the
element layout and growth rule from #3257 (RE-001-record-pushback-115),
and the map entry counts from #4237 (RE-001-optiontypeinfo-maps-115).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from dboptions_groups_115 import (
    ELEMENT_SIZE,
    MAX_SIZE,
    GroupVector,
    OptionGroup,
    build_dboptions_configurable,
)


def test_element_size_is_0x30():
    assert ELEMENT_SIZE == 0x30


def test_group_names_and_heap_split():
    vec = build_dboptions_configurable()
    assert [g.name for g in vec.groups] == [
        "MutableDBOptions", "ImmutableDBOptions"]
    # 16 and 18 chars: both exceed the 15-char SSO limit, so both names
    # are heap-backed in the element (builder _M_create + memcpy path).
    assert all(g.heap_backed for g in vec.groups)
    assert len("MutableDBOptions") == 16
    assert len("ImmutableDBOptions") == 18


def test_sso_boundary():
    assert not OptionGroup("123456789012345", 0, 0, 0).heap_backed  # 15
    assert OptionGroup("1234567890123456", 0, 0, 0).heap_backed     # 16


def test_bases_and_maps():
    vec = build_dboptions_configurable()
    mutable, immutable = vec.groups
    assert mutable.base_offset == 0x20
    assert mutable.map_addr == 0x6506DC0
    assert mutable.map_entries == 19
    assert immutable.base_offset == 0x98
    assert immutable.map_addr == 0x6506D80
    assert immutable.map_entries == 81


def test_registration_order():
    vec = build_dboptions_configurable()
    assert vec.groups[0].name == "MutableDBOptions"
    assert vec.groups[1].name == "ImmutableDBOptions"


def test_vector_grows_0_1_2():
    vec = GroupVector()
    assert (vec.size, vec.capacity, vec.byte_size) == (0, 0, 0)
    vec.register("MutableDBOptions", 0x20, 0x6506DC0, 19)
    assert (vec.size, vec.capacity) == (1, 1)
    vec.register("ImmutableDBOptions", 0x98, 0x6506D80, 81)
    assert (vec.size, vec.capacity) == (2, 2)
    assert vec.byte_size == 2 * ELEMENT_SIZE


def test_capacity_doubles_after_first():
    vec = GroupVector()
    for i in range(5):
        vec.register(f"g{i}", 0x20 + i, 0x6506DC0, 19)
    assert (vec.size, vec.capacity) == (5, 8)


def test_growth_max_size():
    assert MAX_SIZE == (2**63 - 1) // 48
    assert MAX_SIZE == 192153584101141162


def test_append_at_end_keeps_existing():
    vec = build_dboptions_configurable()
    before = list(vec.groups)
    vec.register("Extra", 0x100, 0x6506DC0, 19)
    assert vec.groups[:2] == before
    assert vec.groups[2].name == "Extra"
    assert vec.size == 3


def test_group_repr_names_fields():
    g = OptionGroup("MutableDBOptions", 0x20, 0x6506DC0, 19)
    assert "MutableDBOptions" in repr(g)
    assert "0x6506dc0" in repr(g)


def test_native_width_exactness_2300():
    # Name length is measured in bytes (std::string), not characters:
    # eight 2-byte characters are a 16-byte heap-backed name.
    assert OptionGroup("é" * 8, 0, 0, 0).heap_backed
    assert not OptionGroup("é" * 7, 0, 0, 0).heap_backed
    # Base/map/entries are qwords: wide wraps, bool/float refuse.
    g = OptionGroup("g", (1 << 64) + 0x20, (1 << 64) + 0x1234, (1 << 64) + 3)
    assert g.base_offset == 0x20 and g.map_addr == 0x1234
    assert g.map_entries == 3
    for bad in (True, 1.0, None):
        for args in (((123 if bad is True else bad), 0, 0, 0),
                     ("g", bad, 0, 0),
                     ("g", 0, bad, 0), ("g", 0, 0, bad)):
            try:
                OptionGroup(*args)
            except ValueError:
                pass
            else:
                raise AssertionError(f"accepted {args!r}")
    # A refused register mutates neither capacity nor groups, and a
    # mutated bool capacity refuses before the append.
    vec = GroupVector()
    vec.register("a", 0x20, 0x1000, 1)
    for bad_args in (("b", 1.0, 0x1000, 1),
                     ("b", 0x20, True, 1)):
        try:
            vec.register(*bad_args)
        except ValueError:
            pass
        else:
            raise AssertionError("accepted bad register")
        assert (vec.size, vec.capacity) == (1, 1)
    vec.capacity = True
    try:
        vec.register("b", 0x20, 0x1000, 1)
    except ValueError:
        pass
    else:
        raise AssertionError("accepted bool capacity")
    assert vec.size == 1

def test_register_refuses_broken_vector_shape_before_mutating():
    # A groups container that cannot append used to fail after
    # the growth capacity was already stored, leaving capacity
    # describing a vector that never grew.
    vec = GroupVector()
    vec.register("a", 0x20, 0x1000, 1)
    vec.groups = tuple(vec.groups)
    try:
        vec.register("b", 0x20, 0x1000, 1)
    except ValueError:
        pass
    else:
        raise AssertionError("accepted tuple groups")
    assert vec.capacity == 1
    # Phantom elements and a capacity past MAX_SIZE (including
    # the negative spelling wrapping to a huge qword) refuse
    # with the vector untouched.
    for groups, capacity in (([object()], 1), ([], MAX_SIZE + 1),
                             ([], -1)):
        vec = GroupVector()
        vec.groups = groups
        vec.capacity = capacity
        try:
            vec.register("b", 0x20, 0x1000, 1)
        except ValueError:
            pass
        else:
            raise AssertionError(
                f"accepted groups={groups!r} capacity={capacity!r}")
        assert vec.groups is groups and vec.capacity == capacity
