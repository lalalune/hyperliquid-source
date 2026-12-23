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



def test_register_refuses_broken_vector_shape_before_mutating():
    vec = build_chrootfs()
    vec.groups = tuple(vec.groups)
    try:
        vec.register("x", 0x30, CHROOT_MAP, 1)
    except ValueError:
        pass
    else:
        raise AssertionError("tuple groups accepted")
    assert vec.capacity == 2  # not grown to 4 before the append failed

    vec = GroupVector()
    vec.groups = [object()]
    vec.capacity = 1
    try:
        vec.register("x", 0x30, CHROOT_MAP, 1)
    except ValueError:
        pass
    else:
        raise AssertionError("phantom element counted in size")
    assert vec.capacity == 1 and len(vec.groups) == 1

    for bad_capacity in (-1, MAX_SIZE + 1):
        vec = GroupVector()
        vec.capacity = bad_capacity
        try:
            vec.register("x", 0x30, CHROOT_MAP, 1)
        except ValueError:
            pass
        else:
            raise AssertionError(f"capacity {bad_capacity} accepted")
        assert vec.groups == [] and vec.capacity == bad_capacity


def test_size_reads_validate_stored_vector_0845():
    # size/byte_size are the vector triple's end-begin: a
    # reassigned non-list or phantom element must refuse
    # instead of spelling a group count (or crashing len()).
    for bad in ("ab", {0: 1, 1: 2}, (object(),), iter(()),
                [object()]):
        vec = GroupVector()
        vec.groups = bad
        for read in (lambda: vec.size, lambda: vec.byte_size):
            try:
                read()
                raise AssertionError(
                    f"size accepted stored {type(bad)}")
            except ValueError:
                pass
    vec = build_chrootfs()
    assert (vec.size, vec.byte_size) == (2, 2 * ELEMENT_SIZE)


def test_name_key_must_be_utf8_encodable():
    # A lone surrogate has no UTF-8 byte spelling for the
    # std::string name/key: construction, map entry, and register
    # refuse it (register without mutating), instead of storing it
    # and crashing raw on the heap_backed byte-length read.
    import chrootfs_group_115 as _m
    for bad in ("\ud800", "chroot\udfff", "\ud800" * 16):
        for make in (lambda: OptionGroup(bad, 0x30, CHROOT_MAP, 1),
                     lambda: _m.MapEntry(bad, 0x9, 0x0, 0, False)):
            try:
                make()
            except ValueError:
                pass
            else:
                raise AssertionError(f"accepted surrogate name {bad!r}")
        vec = build_chrootfs()
        try:
            vec.register(bad, 0x30, CHROOT_MAP, 1)
        except ValueError:
            pass
        else:
            raise AssertionError(f"registered surrogate name {bad!r}")
        assert (vec.size, vec.capacity) == (2, 2)
    # A name mutated to a surrogate after construction refuses on
    # the byte-length read with the same ValueError.
    g = OptionGroup("chroot_dir", 0x30, CHROOT_MAP, 1)
    g.name = "\ud800"
    try:
        g.heap_backed
    except ValueError:
        pass
    else:
        raise AssertionError("heap_backed accepted surrogate name")
    # Valid multi-byte names still measure by UTF-8 bytes.
    assert OptionGroup("é" * 8, 0, 0, None).heap_backed



def test_pinned_constants_refused_0315():
    # SSO_LIMIT=0 made the 10-char chroot_dir heap-backed;
    # ELEMENT_SIZE=0 zeroed element/byte sizes; MAX_SIZE=1
    # shrank a full 2-capacity vector's growth to 1;
    # BASE_MAP/CHROOT_MAP/CHROOT_ENTRIES=0 registered
    # groups spelling maps/entries no ctor registered;
    # CHROOT_TYPE=0 still spelled pack type 9.
    import chrootfs_group_115 as tool0315
    names = ('SSO_LIMIT', 'ELEMENT_SIZE', 'MAX_SIZE',
             'BASE_MAP', 'CHROOT_MAP', 'CHROOT_ENTRIES',
             'CHROOT_TYPE')
    saved = {name: getattr(tool0315, name) for name in names}
    try:
        for field in names:
            setattr(tool0315, field, 0 if field != 'MAX_SIZE' else 1)
            try:
                for call in (build_chrootfs, chroot_dir_entry):
                    try:
                        call()
                    except ValueError as exc:
                        assert 'not the pinned value' in str(exc), field
                    else:
                        raise AssertionError(
                            'tampered %s accepted' % field)
            finally:
                setattr(tool0315, field, saved[field])
        del tool0315.SSO_LIMIT
        try:
            OptionGroup("chroot_dir", 0x30, CHROOT_MAP, 1).heap_backed
        except ValueError as exc:
            assert 'not the pinned value' in str(exc)
        else:
            raise AssertionError('deleted SSO_LIMIT accepted')
    finally:
        for name, value in saved.items():
            setattr(tool0315, name, value)
    vec = build_chrootfs()
    assert (vec.size, vec.capacity, vec.byte_size) == (2, 2, 0x60)
    assert not vec.groups[1].heap_backed
    assert chroot_dir_entry().option_type == 9
