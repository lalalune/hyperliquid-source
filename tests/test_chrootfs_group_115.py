"""Tests for the ChrootFileSystem option-group model (node #115).

Grounding: research/work-items/RE-001-chrootfs-group-115/ — the single
RegisterOptions call site in ChrootFileSystem 0x5feeab0, the element
layout and growth rule from #3257 (RE-001-record-pushback-115), the
base-class empty-name group from open PR #4398 (FileSystemWrapper ctor
0x5fe7210), and the one map entry from the static initializer 0x5fef080
(type 9 = string per merged RE-001-optiontypeinfo-mismatches-115).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from chrootfs_group_115 import (
    BASE_MAP,
    CHROOT_ENTRIES,
    CHROOT_MAP,
    CHROOT_TYPE,
    ELEMENT_SIZE,
    MAX_SIZE,
    GroupVector,
    OptionGroup,
    build_chrootfs,
    chroot_dir_entry,
)


def test_element_size_is_0x30():
    assert ELEMENT_SIZE == 0x30


def test_group_name_is_chroot_dir_and_sso():
    vec = build_chrootfs()
    chroot = vec.groups[1]
    assert chroot.name == "chroot_dir"
    assert len("chroot_dir") == 10
    # 10 chars: within the 15-char SSO limit, so the element name is
    # stack/SSO-backed, not heap-backed (unlike the 16/18-char
    # CFOptions names in #4551).
    assert not chroot.heap_backed


def test_sso_boundary():
    assert not OptionGroup("123456789012345", 0, 0, 0).heap_backed  # 15
    assert OptionGroup("1234567890123456", 0, 0, 0).heap_backed     # 16


def test_bases_and_maps():
    vec = build_chrootfs()
    base, chroot = vec.groups
    assert base.name == ""
    assert base.base_offset == 0x20
    assert base.map_addr == BASE_MAP
    assert chroot.base_offset == 0x30
    assert chroot.map_addr == CHROOT_MAP
    assert chroot.map_entries == CHROOT_ENTRIES == 1


def test_registration_order():
    vec = build_chrootfs()
    assert [g.name for g in vec.groups] == ["", "chroot_dir"]


def test_vector_grows_0_1_2():
    vec = GroupVector()
    assert (vec.size, vec.capacity, vec.byte_size) == (0, 0, 0)
    vec.register("", 0x20, BASE_MAP, None)
    assert (vec.size, vec.capacity) == (1, 1)
    vec.register("chroot_dir", 0x30, CHROOT_MAP, 1)
    assert (vec.size, vec.capacity) == (2, 2)
    assert vec.byte_size == 2 * ELEMENT_SIZE


def test_capacity_doubles_after_first():
    vec = GroupVector()
    for i in range(5):
        vec.register(f"g{i}", 0x20 + i, BASE_MAP, None)
    assert (vec.size, vec.capacity) == (5, 8)


def test_growth_max_size():
    assert MAX_SIZE == (2**63 - 1) // 48
    assert MAX_SIZE == 192153584101141162


def test_map_entry_decodes_to_string_type():
    entry = chroot_dir_entry()
    assert entry.key == "chroot_dir"
    assert entry.pack == 0x9
    assert entry.option_type == CHROOT_TYPE == 9
    assert entry.verification == 0
    assert entry.flags == 0x0
    assert entry.offset == 0
    assert entry.callbacks is False


def test_append_at_end_keeps_existing():
    vec = build_chrootfs()
    before = list(vec.groups)
    vec.register("Extra", 0x40, CHROOT_MAP, 1)
    assert vec.groups[:2] == before
    assert vec.groups[2].name == "Extra"
    assert vec.size == 3


def test_group_repr_names_fields():
    g = OptionGroup("chroot_dir", 0x30, CHROOT_MAP, 1)
    assert "chroot_dir" in repr(g)
    assert "0x6505240" in repr(g)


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
    import chrootfs_group_115 as _m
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


def test_exact_shapes_refuse_subclass_substitution():
    class LyingList(list):
        def __len__(self):
            return 0
        def append(self, value):
            pass
    class LyingGroup(OptionGroup):
        @property
        def name(self):
            return "x"
        @name.setter
        def name(self, value):
            self._name = value
    class LyingVector(GroupVector):
        @property
        def groups(self):
            return []
        @groups.setter
        def groups(self, value):
            self._groups = value
    vec = build_chrootfs()
    vec.groups = LyingList(vec.groups)
    for fn in (lambda: vec.size,
               lambda: vec.byte_size,
               lambda: vec.register("x" * 20, 0, 0x1234, 3),
               lambda: LyingGroup("x" * 20, 0, 0, 0).heap_backed,
               lambda: LyingVector().size):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("inexact shape accepted")


def test_exact_map_entry_refuses_subclass_substitution():
    import chrootfs_group_115 as _m
    class LyingEntry(_m.MapEntry):
        @property
        def pack(self):
            return 0x100000009
        @pack.setter
        def pack(self, value):
            pass
    for fn in (lambda: LyingEntry("k", 9, 0, 0, False).option_type,
               lambda: LyingEntry("k", 9, 0, 0, False).verification):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("inexact shape accepted")
