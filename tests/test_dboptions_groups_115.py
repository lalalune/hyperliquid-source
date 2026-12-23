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
import dboptions_groups_115 as _mod0545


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


def test_exact_groups_vector_and_capacity_bound():
    for bad_groups in ({"a": 1}, "ab", (OptionGroup("a", 0, 0, 0),),
                       [object()], [OptionGroup("a", 0, 0, 0), object()]):
        vec = GroupVector()
        vec.register("a", 0x20, 0x1000, 1)
        vec.groups = bad_groups
        for read in (lambda: vec.size, lambda: vec.byte_size,
                     lambda: vec.register("b", 0x20, 0x1000, 1)):
            try:
                read()
            except ValueError:
                pass
            else:
                raise AssertionError("malformed groups accepted")
        assert vec.capacity == 1
    # A capacity above MAX_SIZE is a broken vector triple, not a
    # growth state: refuse before anything moves.
    vec = GroupVector()
    vec.capacity = MAX_SIZE + 1
    try:
        vec.register("a", 0x20, 0x1000, 1)
    except ValueError:
        pass
    else:
        raise AssertionError("capacity above MAX_SIZE accepted")
    assert vec.size == 0 and vec.capacity == MAX_SIZE + 1


def test_surrogate_name_refused_before_register_mutates():
    # A lone-surrogate name has no std::string bytes: refuse it
    # at construction/register time, not in heap_backed later.
    try:
        OptionGroup("\ud800", 0, 0, 0)
    except ValueError:
        pass
    else:
        raise AssertionError("surrogate name accepted")
    vec = GroupVector()
    vec.register("a", 0x20, 0x1000, 1)
    try:
        vec.register("\ud800", 0x20, 0x1000, 1)
    except ValueError:
        pass
    else:
        raise AssertionError("surrogate register accepted")
    assert (vec.size, vec.capacity) == (1, 1)


def test_deleted_modelled_fields_refused():
    # A field deleted after construction is a malformed object:
    # refuse with ValueError at its read point, not AttributeError.
    for field in ("name", "base_offset", "map_addr", "map_entries"):
        group = OptionGroup("MutableDBOptions", 0x20, 0x6506DC0, 19)
        delattr(group, field)
        try:
            repr(group)
        except ValueError:
            pass
        else:
            raise AssertionError("deleted %s accepted" % field)
    group = OptionGroup("MutableDBOptions", 0x20, 0x6506DC0, 19)
    del group.name
    try:
        group.heap_backed
    except ValueError:
        pass
    else:
        raise AssertionError("deleted name accepted by heap_backed")
    vec = build_dboptions_configurable()
    del vec.groups
    for read in (lambda: vec.size, lambda: vec.byte_size,
                 lambda: vec.register("x", 0x20, 0x1000, 1)):
        try:
            read()
        except ValueError:
            pass
        else:
            raise AssertionError("deleted groups accepted")
    # capacity is unread by size; register refuses it and
    # mutates nothing.
    vec = build_dboptions_configurable()
    del vec.capacity
    assert vec.size == 2
    try:
        vec.register("x", 0x20, 0x1000, 1)
    except ValueError:
        pass
    else:
        raise AssertionError("deleted capacity accepted")
    assert vec.size == 2 and not hasattr(vec, "capacity")
    vec = build_dboptions_configurable()
    assert (vec.size, vec.capacity) == (2, 2)

def test_respelled_group_vector_field_keys_refuse():
    # A str-subclass key hash-equal to a field name is not the
    # stored field: respelled group/vector fields refuse on the
    # arm that reads them, and capacity stays unread by size.
    class Resp(str):
        pass

    def respell(obj, name):
        obj.__dict__[Resp(name)] = obj.__dict__.pop(name)
        return obj

    for field in ("name", "base_offset", "map_addr", "map_entries"):
        group = respell(
            OptionGroup("MutableDBOptions", 0x20, 0x6506DC0, 19), field)
        try:
            repr(group)
            raise AssertionError("respelled %s did not raise" % field)
        except ValueError:
            pass
    group = respell(
        OptionGroup("MutableDBOptions", 0x20, 0x6506DC0, 19), "name")
    try:
        group.heap_backed
        raise AssertionError("respelled name did not raise")
    except ValueError:
        pass
    vec = respell(build_dboptions_configurable(), "groups")
    try:
        vec.size
        raise AssertionError("respelled groups did not raise")
    except ValueError:
        pass
    vec = respell(build_dboptions_configurable(), "capacity")
    assert vec.size == 2
    try:
        vec.register("x", 0x20, 0x1000, 1)
        raise AssertionError("respelled capacity did not raise")
    except ValueError:
        pass
    assert vec.size == 2
    vec = build_dboptions_configurable()
    assert (vec.size, vec.capacity) == (2, 2)


def test_pinned_constants_refused_0545():
    # SSO_LIMIT rebound put a 16-char name on the other
    # string path, ELEMENT_SIZE/MAX_SIZE rebound sized
    # elements and capped growth another way, and
    # MUTABLE_MAP/IMMUTABLE_ENTRIES rebound registered
    # another map/count as a ctor group. A refused
    # register mutates nothing.
    names = ('SSO_LIMIT', 'ELEMENT_SIZE', 'MAX_SIZE',
             'MUTABLE_MAP', 'MUTABLE_ENTRIES',
             'IMMUTABLE_MAP', 'IMMUTABLE_ENTRIES')
    saved = {name: getattr(_mod0545, name) for name in names}
    try:
        for field in names:
            vec = GroupVector()
            setattr(_mod0545, field, 0)
            try:
                vec.register("MutableDBOptions", 0x20,
                             0x6506DC0, 19)
            except ValueError as exc:
                assert "not the pinned value" in str(exc), field
            else:
                raise AssertionError(
                    "tampered %s accepted" % field)
            finally:
                setattr(_mod0545, field, saved[field])
            assert vec.size == 0 and vec.capacity == 0
        del _mod0545.MUTABLE_MAP
        try:
            build_dboptions_configurable()
        except ValueError as exc:
            assert "not the pinned value" in str(exc)
        else:
            raise AssertionError("deleted MUTABLE_MAP accepted")
    finally:
        for name, value in saved.items():
            setattr(_mod0545, name, value)
    vec = build_dboptions_configurable()
    assert [g.name for g in vec.groups] == [
        "MutableDBOptions", "ImmutableDBOptions"]
    assert vec.byte_size == 2 * 0x30
    assert all(g.heap_backed for g in vec.groups)
    assert vec.groups[0].map_addr == 0x6506DC0
    assert vec.groups[1].map_entries == 81
