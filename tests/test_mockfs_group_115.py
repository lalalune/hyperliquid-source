"""Tests for the MockFileSystem option-group model (node #115).

Grounding: research/work-items/RE-001-mockfs-group-115/ — the single
RegisterOptions call site in MockFileSystem 0x6028a60, the element
layout and growth rule from #3257 (RE-001-record-pushback-115), and the
one map entry from the static initializer 0x6029d10 (type 0 = bool per
merged RE-001-optiontypeinfo-mismatches-115).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from mockfs_group_115 import (
    ELEMENT_SIZE,
    MAX_SIZE,
    MOCKFS_ENTRIES,
    MOCKFS_MAP,
    MOCKFS_TYPE,
    OBJECT_SIZE,
    GroupVector,
    MockFileSystem,
    OptionGroup,
    build_mockfs,
    supports_direct_io_entry,
)


def test_element_size_is_0x30():
    assert ELEMENT_SIZE == 0x30


def test_object_size_is_0x98():
    assert OBJECT_SIZE == 0x98
    assert build_mockfs().object_size == 0x98


def test_group_name_is_empty_and_sso():
    fs = build_mockfs()
    group = fs.groups.groups[0]
    assert group.name == ""
    assert len("") == 0
    # Empty name: within the 15-char SSO limit, so the element name is
    # stack/SSO-backed, not heap-backed.
    assert not group.heap_backed


def test_sso_boundary():
    assert not OptionGroup("123456789012345", 0, 0, 0).heap_backed  # 15
    assert OptionGroup("1234567890123456", 0, 0, 0).heap_backed     # 16
    # The map key is 18 chars, so it is heap-backed (unlike the group name).
    assert len("supports_direct_io") == 18
    assert OptionGroup("supports_direct_io", 0, 0, 0).heap_backed


def test_base_and_map():
    fs = build_mockfs()
    group = fs.groups.groups[0]
    assert group.base_offset == 0x90
    assert group.map_addr == MOCKFS_MAP
    assert group.map_entries == MOCKFS_ENTRIES == 1


def test_single_group_vector():
    fs = build_mockfs()
    assert fs.groups.size == 1
    assert fs.groups.capacity == 1
    assert fs.groups.byte_size == ELEMENT_SIZE
    assert [g.name for g in fs.groups.groups] == [""]


def test_vector_grows_0_1():
    vec = GroupVector()
    assert (vec.size, vec.capacity, vec.byte_size) == (0, 0, 0)
    vec.register("", 0x90, MOCKFS_MAP, 1)
    assert (vec.size, vec.capacity) == (1, 1)
    assert vec.byte_size == ELEMENT_SIZE


def test_capacity_doubles_after_first():
    vec = GroupVector()
    for i in range(5):
        vec.register(f"g{i}", 0x20 + i, MOCKFS_MAP, None)
    assert (vec.size, vec.capacity) == (5, 8)


def test_growth_max_size():
    assert MAX_SIZE == (2**63 - 1) // 48
    assert MAX_SIZE == 192153584101141162


def test_map_entry_decodes_to_bool_type():
    entry = supports_direct_io_entry()
    assert entry.key == "supports_direct_io"
    assert entry.pack == 0x0
    assert entry.option_type == MOCKFS_TYPE == 0
    assert entry.verification == 0
    assert entry.flags == 0x0
    assert entry.offset == 0
    assert entry.callbacks is False


def test_creators_default_true():
    # Both creators (invoker 0x5fe58b0, MockEnv::Create 0x6028d80) pass
    # bool=true; the flag is set after construction through the option.
    assert build_mockfs(True).supports_direct_io is True
    assert build_mockfs(False).supports_direct_io is False


def test_group_repr_names_fields():
    g = OptionGroup("", 0x90, MOCKFS_MAP, 1)
    assert "0x65058e0" in repr(g)
    assert "0x90" in repr(g)


def test_mockfs_class_layout_offsets():
    fs = MockFileSystem(True)
    assert fs.groups.groups[0].base_offset == 0x90


def test_native_width_exactness_2300():
    # Name length is measured in bytes (std::string), not characters:
    # eight 2-byte characters are a 16-byte heap-backed name.
    assert OptionGroup("é" * 8, 0, 0, None).heap_backed
    assert not OptionGroup("é" * 7, 0, 0, None).heap_backed
    # Base/map/entries are qwords: wide wraps, bool/float refuse.
    g = OptionGroup("g", (1 << 64) + 0x20, (1 << 64) + 0x1234, None)
    assert g.base_offset == 0x20 and g.map_addr == 0x1234
    assert g.map_entries is None
    for bad in (True, 1.0, None):
        for args in (((123 if bad is True else bad), 0, 0, None),
                     ("g", bad, 0, None),
                     ("g", 0, bad, None)):
            try:
                OptionGroup(*args)
            except ValueError:
                pass
            else:
                raise AssertionError(f"accepted {args!r}")
    # A refused register mutates neither capacity nor groups, and a
    # mutated bool capacity refuses before the append.
    vec = GroupVector()
    vec.register("a", 0x20, 0x1000, None)
    for bad_args in (("b", 1.0, 0x1000, None),
                     ("b", 0x20, True, None)):
        try:
            vec.register(*bad_args)
        except ValueError:
            pass
        else:
            raise AssertionError("accepted bad register")
        assert (vec.size, vec.capacity) == (1, 1)
    vec.capacity = True
    try:
        vec.register("b", 0x20, 0x1000, None)
    except ValueError:
        pass
    else:
        raise AssertionError("accepted bool capacity")
    assert vec.size == 1

    # MapEntry pack/flags are qwords, offset signed qword.
    import mockfs_group_115 as _m
    e = _m.MapEntry("k", (1 << 64) + 0x100000009, (1 << 64) + 0x400, -1, False)
    assert e.pack == 0x100000009 and e.option_type == 9
    assert e.verification == 1 and e.flags == 0x400 and e.offset == -1
    for bad in (True, 1.0):
        for args in (("k", bad, 0, 0, False), ("k", 0, bad, 0, False),
                     ("k", 0, 0, bad, False), ("k", 0, 0, 0, bad if bad is not True else 1)):
            try:
                _m.MapEntry(*args)
            except ValueError:
                pass
            else:
                raise AssertionError(f"accepted {args!r}")

    # supports_direct_io is a bool byte at +0x90.
    import mockfs_group_115 as _mf
    assert _mf.build_mockfs(1).supports_direct_io is True
    assert _mf.build_mockfs(256).supports_direct_io is False
    for bad in (1.0, "yes", None):
        try:
            _mf.build_mockfs(bad)
        except ValueError:
            pass
        else:
            raise AssertionError("accepted bad supports_direct_io")


def test_stored_groups_must_be_a_list():
    for bad in ("ab", {0: 1, 1: 2}, (object(),), iter(())):
        vec = GroupVector()
        vec.groups = bad
        try:
            vec.register("g", 0x20, 0x1000, None)
            raise AssertionError(f"accepted stored {type(bad)}")
        except ValueError:
            pass
        assert vec.capacity == 0  # refused before any growth
        try:
            vec.size
            raise AssertionError("size accepted stored vector")
        except ValueError:
            pass
    vec = GroupVector()
    vec.register("g", 0x20, 0x1000, None)
    assert (vec.size, vec.capacity) == (1, 1)


def test_register_refuses_phantom_and_overmax_0845():
    # A phantom element is not a 0x30-byte OptionGroup record:
    # counting it would grow/append past a size the vector
    # never held. Capacity above MAX_SIZE (including a wrapped
    # negative) is a broken vector triple. Both refuse before
    # any growth or append.
    vec = GroupVector()
    vec.groups = [object()]
    vec.capacity = 1
    try:
        vec.register("x", 0x30, MOCKFS_MAP, 1)
        raise AssertionError("phantom element counted in size")
    except ValueError:
        pass
    assert vec.capacity == 1 and len(vec.groups) == 1
    try:
        vec.size
        raise AssertionError("size counted phantom element")
    except ValueError:
        pass
    for bad_capacity in (-1, MAX_SIZE + 1):
        vec = GroupVector()
        vec.capacity = bad_capacity
        try:
            vec.register("x", 0x30, MOCKFS_MAP, 1)
            raise AssertionError(f"capacity {bad_capacity} accepted")
        except ValueError:
            pass
        assert vec.groups == [] and vec.capacity == bad_capacity


def test_name_must_be_utf8_encodable_1934():
    # A native std::string holds bytes, so a lone-surrogate name/key
    # has no byte spelling: construction and registration refuse it
    # with ValueError (heap_backed used to crash with
    # UnicodeEncodeError), and a refused register mutates nothing.
    import mockfs_group_115 as _m
    for bad in ("\ud800", "\udcff", "ok\ud800"):
        for make in (lambda: OptionGroup(bad, 0, 0, None),
                     lambda: _m.MapEntry(bad, 0, 0, 0, False)):
            try:
                make()
            except ValueError:
                pass
            else:
                raise AssertionError(f"accepted surrogate name {bad!r}")
        vec = GroupVector()
        try:
            vec.register(bad, 0x20, MOCKFS_MAP, None)
        except ValueError:
            pass
        else:
            raise AssertionError(f"registered surrogate name {bad!r}")
        assert (vec.size, vec.capacity, vec.groups) == (0, 0, [])
    group = OptionGroup("ok", 0, 0, None)
    group.name = "\ud800"
    try:
        group.heap_backed
    except ValueError:
        pass
    else:
        raise AssertionError("mutated surrogate name measured as SSO/heap")
    # Plain and multi-byte UTF-8 names are unchanged.
    assert not OptionGroup("é" * 7, 0, 0, None).heap_backed
    assert OptionGroup("é" * 8, 0, 0, None).heap_backed
