"""Tests for the ConfigurableCFOptions option-group model (node #115).

Grounding: research/work-items/RE-001-cfoptions-groups-115/ — the two
RegisterOptions call sites in ConfigurableCFOptions 0x6086e00, the
element layout and growth rule from #3257 (RE-001-record-pushback-115),
and the map entry counts from #4263 (RE-001-cfoptions-maps-115).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import cfoptions_groups_115 as m
from cfoptions_groups_115 import (
    ELEMENT_SIZE,
    MAX_SIZE,
    GroupVector,
    OptionGroup,
    build_cfoptions_configurable,
)


def test_element_size_is_0x30():
    assert ELEMENT_SIZE == 0x30


def test_group_names_and_heap_split():
    vec = build_cfoptions_configurable()
    assert [g.name for g in vec.groups] == [
        "MutableCFOptions", "ImmutableCFOptions"]
    # 16 and 18 chars: both exceed the 15-char SSO limit, so both names
    # are heap-backed in the element (builder _M_create + memcpy path).
    assert all(g.heap_backed for g in vec.groups)
    assert len("MutableCFOptions") == 16
    assert len("ImmutableCFOptions") == 18


def test_sso_boundary():
    assert not OptionGroup("123456789012345", 0, 0, 0).heap_backed  # 15
    assert OptionGroup("1234567890123456", 0, 0, 0).heap_backed     # 16


def test_bases_and_maps():
    vec = build_cfoptions_configurable()
    mutable, immutable = vec.groups
    assert mutable.base_offset == 0x20
    assert mutable.map_addr == 0x6506B20
    assert mutable.map_entries == 62
    assert immutable.base_offset == 0x218
    assert immutable.map_addr == 0x6506AE0
    assert immutable.map_entries == 31


def test_registration_order():
    vec = build_cfoptions_configurable()
    assert vec.groups[0].name == "MutableCFOptions"
    assert vec.groups[1].name == "ImmutableCFOptions"


def test_vector_grows_0_1_2():
    vec = GroupVector()
    assert (vec.size, vec.capacity, vec.byte_size) == (0, 0, 0)
    vec.register("MutableCFOptions", 0x20, 0x6506B20, 62)
    assert (vec.size, vec.capacity) == (1, 1)
    vec.register("ImmutableCFOptions", 0x218, 0x6506AE0, 31)
    assert (vec.size, vec.capacity) == (2, 2)
    assert vec.byte_size == 2 * ELEMENT_SIZE


def test_capacity_doubles_after_first():
    vec = GroupVector()
    for i in range(5):
        vec.register(f"g{i}", 0x20 + i, 0x6506B20, 62)
    assert (vec.size, vec.capacity) == (5, 8)


def test_growth_max_size():
    assert MAX_SIZE == (2**63 - 1) // 48
    assert MAX_SIZE == 192153584101141162


def test_append_at_end_keeps_existing():
    vec = build_cfoptions_configurable()
    before = list(vec.groups)
    vec.register("Extra", 0x300, 0x6506B20, 62)
    assert vec.groups[:2] == before
    assert vec.groups[2].name == "Extra"
    assert vec.size == 3


def test_group_repr_names_fields():
    g = OptionGroup("MutableCFOptions", 0x20, 0x6506B20, 62)
    assert "MutableCFOptions" in repr(g)
    assert "0x6506b20" in repr(g)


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


def test_register_refuses_non_list_groups_and_surrogate_name():
    # A tuple/dict groups replacement refuses before capacity
    # grows; a lone-surrogate name has no std::string bytes.
    vec = GroupVector()
    vec.register("a", 0x20, 0x1000, 1)
    kept = list(vec.groups)
    for bad_groups in (tuple(kept), {"a": kept[0]}, "a"):
        vec.groups = bad_groups
        try:
            vec.register("b", 0x20, 0x1000, 1)
        except ValueError:
            pass
        else:
            raise AssertionError("non-list groups not refused")
        assert vec.capacity == 1
    vec.groups = kept
    assert (vec.size, vec.capacity) == (1, 1)
    try:
        OptionGroup("\ud800", 0, 0, 0)
    except ValueError:
        pass
    else:
        raise AssertionError("surrogate name accepted")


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


def test_deleted_modelled_fields_refuse_with_value_error():
    # A field deleted after construction is malformed, like a
    # replaced container or a bool capacity: ValueError naming the
    # field, not a raw AttributeError, and a refused register
    # mutates nothing.
    for field in ("name", "base_offset", "map_addr", "map_entries"):
        group = OptionGroup("MutableCFOptions", 0x20, 0x6506B20, 62)
        delattr(group, field)
        try:
            repr(group)
        except ValueError:
            pass
        else:
            raise AssertionError(f"deleted {field} accepted in repr")
    group = OptionGroup("MutableCFOptions", 0x20, 0x6506B20, 62)
    del group.name
    try:
        group.heap_backed
    except ValueError:
        pass
    else:
        raise AssertionError("deleted name accepted in heap_backed")
    vec = build_cfoptions_configurable()
    del vec.groups
    for read in (lambda: vec.size, lambda: vec.byte_size,
                 lambda: vec.register("x", 0x20, 0x1000, 1)):
        try:
            read()
        except ValueError:
            pass
        else:
            raise AssertionError("deleted groups accepted")
    assert vec.capacity == 2
    vec = build_cfoptions_configurable()
    del vec.capacity
    assert vec.size == 2  # capacity is unread by size
    try:
        vec.register("x", 0x20, 0x1000, 1)
    except ValueError:
        pass
    else:
        raise AssertionError("deleted capacity accepted in register")
    assert vec.size == 2
    intact = build_cfoptions_configurable()
    assert (intact.size, intact.capacity) == (2, 2)
    assert intact.groups[0].heap_backed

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
            OptionGroup("MutableCFOptions", 0x20, 0x6506B20, 62), field)
        try:
            repr(group)
            raise AssertionError("respelled %s did not raise" % field)
        except ValueError:
            pass
    group = respell(
        OptionGroup("MutableCFOptions", 0x20, 0x6506B20, 62), "name")
    try:
        group.heap_backed
        raise AssertionError("respelled name did not raise")
    except ValueError:
        pass
    vec = respell(build_cfoptions_configurable(), "groups")
    try:
        vec.size
        raise AssertionError("respelled groups did not raise")
    except ValueError:
        pass
    vec = respell(build_cfoptions_configurable(), "capacity")
    assert vec.size == 2
    try:
        vec.register("x", 0x20, 0x1000, 1)
        raise AssertionError("respelled capacity did not raise")
    except ValueError:
        pass
    assert vec.size == 2
    vec = build_cfoptions_configurable()
    assert (vec.size, vec.capacity) == (2, 2)

def test_deleted_module_fields_refused():
    cases = [
        ('_exact', lambda: m._signed(1, 64, 'x')),
        ('_name', lambda: m.OptionGroup('g', 0, 0, 0)),
        ('SSO_LIMIT', lambda: m.OptionGroup('g', 0, 0, 0).heap_backed),
        ('ELEMENT_SIZE', lambda: m.OptionGroup('g', 0, 0, 0).element_bytes),
        ('OptionGroup', lambda: m.GroupVector()),
        ('MAX_SIZE', lambda: m.GroupVector().register('g', 0, 0, 0)),
        ('MUTABLE_MAP', lambda: m.build_cfoptions_configurable()),
        ('GroupVector', lambda: m.build_cfoptions_configurable()),
    ]
    for field, call in cases:
        saved = getattr(m, field)
        delattr(m, field)
        try:
            try:
                call()
            except ValueError as exc:
                assert 'missing field' in str(exc)
            else:
                raise AssertionError('deleted %s did not raise' % field)
        finally:
            setattr(m, field, saved)


def test_pinned_constants_refused_0215():
    # SSO_LIMIT=100 spelled the 16-char MutableCFOptions
    # name SSO-resident; ELEMENT_SIZE=1 spelled a 1-byte
    # record / 2-byte vector; MAX_SIZE=1 grew capacity
    # 1 -> 1 while size reached 2; MUTABLE_ENTRIES=0 /
    # IMMUTABLE_MAP=0 registered groups with 0 entries /
    # a null map.
    names = ('SSO_LIMIT', 'ELEMENT_SIZE', 'MAX_SIZE',
             'MUTABLE_MAP', 'MUTABLE_ENTRIES',
             'IMMUTABLE_MAP', 'IMMUTABLE_ENTRIES')
    saved = {name: getattr(m, name) for name in names}
    group = m.OptionGroup('MutableCFOptions', 0x20,
                          saved['MUTABLE_MAP'], 62)
    cases = (
        ('SSO_LIMIT', 100, lambda: group.heap_backed),
        ('ELEMENT_SIZE', 1, lambda: group.element_bytes),
        ('MAX_SIZE', 1, m.build_cfoptions_configurable),
        ('MUTABLE_MAP', 0, m.build_cfoptions_configurable),
        ('MUTABLE_ENTRIES', 0, m.build_cfoptions_configurable),
        ('IMMUTABLE_MAP', 0, m.build_cfoptions_configurable),
        ('IMMUTABLE_ENTRIES', 0, m.build_cfoptions_configurable),
    )
    try:
        for field, bad, call in cases:
            setattr(m, field, bad)
            try:
                call()
            except ValueError as exc:
                assert 'not the pinned value' in str(exc), field
            else:
                raise AssertionError('tampered %s accepted' % field)
            finally:
                setattr(m, field, saved[field])
    finally:
        for name, value in saved.items():
            setattr(m, name, value)
    vec = m.build_cfoptions_configurable()
    assert [g.heap_backed for g in vec.groups] == [True, True]
    assert vec.byte_size == 0x60
    assert [(g.map_addr, g.map_entries) for g in vec.groups] == [
        (0x6506B20, 62), (0x6506AE0, 31)]
