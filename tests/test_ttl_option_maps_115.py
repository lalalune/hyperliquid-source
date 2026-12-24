import operator
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from ttl_option_maps_115 import (EMPTY_MAP, INITIALIZER, INSERT_HELPER,
                                 MAP_ENTRIES, entry_for, lookup,
                                 pack_source, ttl_has_own_pack_and_flags)


def test_four_maps_each_hold_one_entry():
    assert len(MAP_ENTRIES) == 4
    for addr in (0x6509480, 0x6509440, 0x6509400, 0x65093C0):
        assert entry_for(addr) is not None


def test_keys_are_the_initializer_keys():
    assert entry_for(0x6509480)["key"] == "user_operator"
    assert entry_for(0x6509440)["key"] == "ttl"
    assert entry_for(0x6509400)["key"] == "user_filter_factory"
    assert entry_for(0x65093C0)["key"] == "user_filter"


def test_three_entries_carry_type_22_and_ttl_carries_type_2():
    for addr in (0x6509480, 0x6509400, 0x65093C0):
        entry = entry_for(addr)
        assert entry["type"] == 22
    ttl = entry_for(0x6509440)
    assert ttl["type"] == 2
    assert ttl["pack"] == 0x2
    assert ttl["verification"] == 0


def test_only_user_filter_factory_carries_verification_3():
    for addr, entry in ((a, entry_for(a)) for a in MAP_ENTRIES):
        if addr == 0x6509400:
            assert entry["verification"] == 3
            assert entry["pack"] == 0x300000016
        elif addr == 0x6509440:
            assert entry["verification"] == 0
        else:
            assert entry["verification"] == 1
            assert entry["pack"] == 0x100000016


def test_only_user_filter_carries_flags_0x1200_and_ttl_carries_zero():
    for addr in MAP_ENTRIES:
        entry = entry_for(addr)
        if addr == 0x65093C0:
            assert entry["flags"] == 0x1200
        elif addr == 0x6509440:
            assert entry["flags"] == 0x0
        else:
            assert entry["flags"] == 0x400


def test_insert_sites_are_the_initializer_inserts():
    assert entry_for(0x6509480)["insert_site"] == 0x62070C2
    assert entry_for(0x6509440)["insert_site"] == 0x620726B
    assert entry_for(0x6509400)["insert_site"] == 0x620740B
    assert entry_for(0x65093C0)["insert_site"] == 0x6207575


def test_pack_sources():
    assert pack_source(0x6509480) == "got:0x458f68"
    assert pack_source(0x6509440) == "immediate"
    assert pack_source(0x6509400) == "got:0x4594e8"
    assert pack_source(0x65093C0) == "got:0x458f68"


def test_ttl_carries_its_own_pack_and_flags():
    assert ttl_has_own_pack_and_flags()


def test_lookup_matches_only_the_inserted_key():
    assert lookup(0x6509440, "ttl")
    assert not lookup(0x6509440, "user_filter")
    assert lookup(0x65093C0, "user_filter")
    assert not lookup(0x65093C0, "ttl")
    assert not lookup(EMPTY_MAP, "ttl")


def test_initializer_and_insert_helper_addresses():
    assert INITIALIZER == 0x6206EF0
    assert INSERT_HELPER == 0x5D405B0
    assert entry_for(EMPTY_MAP) is None


def test_native_width_exactness_2300():
    # Map addresses are qwords: wide wraps to the same map, while
    # float/bool spellings that hash-equal the address refuse.
    assert entry_for((1 << 64) + 0x6509440)["key"] == "ttl"
    assert pack_source((1 << 64) + 0x6509440) == "immediate"
    assert lookup((1 << 64) + 0x65093C0, "user_filter")
    for bad in (float(0x6509440), True, "0x6509440", None):
        for fn in (entry_for, pack_source):
            try:
                fn(bad)
            except ValueError:
                pass
            else:
                raise AssertionError(f"accepted {bad!r}")
    # The empty map never reads the key; a present entry refuses a
    # non-text key instead of comparing unequal silently.
    assert not lookup(EMPTY_MAP, 123)
    try:
        lookup(0x6509440, 123)
    except ValueError:
        pass
    else:
        raise AssertionError("accepted non-text key")


def test_pinned_map_entries_are_read_only():
    # MAP_ENTRIES pins the initializer's four inserts; rewriting an
    # entry in place must not change what lookup/entry_for report.
    for mutate in (lambda: operator.setitem(MAP_ENTRIES,
                       0x6509440, ("evil", 0, 0, 0, 0, 0)),
                   lambda: operator.delitem(MAP_ENTRIES, 0x6509440)):
        try:
            mutate()
        except TypeError:
            pass
        else:
            raise AssertionError("MAP_ENTRIES is mutable")
    assert entry_for(0x6509440)["key"] == "ttl"
    assert lookup(0x6509440, "ttl")


import unittest as _unittest_2245
def _pinned_constants_refused_2245():
    # MAP_ENTRIES rebound to {} returned None for the user_operator map;
    # INITIALIZER deleted was never read by the lookup.
    import ttl_option_maps_115 as mod
    names = ('MAP_ENTRIES', 'EMPTY_MAP', 'INITIALIZER', 'INSERT_HELPER',
             'PACK_GOT_SLOT_TYPE22_VER1', 'PACK_GOT_SLOT_TYPE22_VER3',)
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.entry_for(0x6509480)
        except ValueError as exc:
            assert 'not the pinned value' in str(exc), exc
        else:
            raise AssertionError('tampered constant accepted')
    try:
        for field in names:
            setattr(mod, field, object())
            try:
                refused()
            finally:
                setattr(mod, field, saved[field])
        mod.MAP_ENTRIES = {}
        try:
            refused()
        finally:
            mod.MAP_ENTRIES = saved['MAP_ENTRIES']
        del mod.INITIALIZER
        try:
            refused()
        finally:
            mod.INITIALIZER = saved['INITIALIZER']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.entry_for(0x6509480)['key'] == 'user_operator'
    assert mod.entry_for(0x6509480)['pack'] == 0x100000016
    assert mod.entry_for(0x65094C0) is None
    assert mod.lookup(0x6509440, 'ttl') is True
    assert mod.pack_source(0x6509440) == 'immediate'
    assert mod.ttl_has_own_pack_and_flags() is True



class PinnedConstantsRefused2245(_unittest_2245.TestCase):
    def test_pinned_constants_refused_2245(self):
        _pinned_constants_refused_2245()
