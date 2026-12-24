#!/usr/bin/env python3
"""Model of the four TTL OptionTypeInfo map entries (node #115).

The static initializer 0x6206ef0 inserts exactly one entry into each of
four static OptionTypeInfo maps. The pack's low 32 bits are the type (22)
and its high 32 bits are the verification: 0x100000016 = type 22 /
verification 1, 0x300000016 = type 22 / verification 3. Three entries
carry type 22; only 'user_filter_factory' carries verification 3, and
only 'user_filter' carries flags 0x1200 (the others 0x400).

The 'ttl' entry is the odd one: its block builds the record directly at
-0x1d0(%rbp) and writes its OWN pack/flags into the record's +0xa8/+0xb0
slots (movq $0x2 at 0x62071a8, movl $0x0 at 0x62071b3), so it carries
pack 0x2 (type 2, verification 0) and flags 0x0. It calls no record init
(0x5e32b10) and loads no GOT pack. (An earlier version of this packet
claimed the ttl entry inherited the preceding block's 0x100000016/0x400;
that was wrong -- the slopbot review on PR #4498 caught it, and the
binary confirms the ttl block writes its own 2/0.)

A fifth map, 0x65094c0, is zeroed at the initializer entry (0x6206ef5)
and atexit-registered, but the initializer inserts nothing into it.
"""
from __future__ import annotations

from types import MappingProxyType

# The four map entries inserted by the initializer 0x6206ef0.
# Read-only: these pin the initializer's inserts, so an importer
# must not rewrite a key/pack/flags/site before lookup reads it.
# map address -> (key, key literal, pack, flags, insert site, atexit site)
MAP_ENTRIES = MappingProxyType({
    0x6509480: ("user_operator", 0x44C438, 0x100000016, 0x400,
                0x62070C2, 0x62070F4),
    0x6509440: ("ttl", 0x4322BE, 0x2, 0x0,
                0x620726B, 0x62072D4),
    0x6509400: ("user_filter_factory", 0x44FFE6, 0x300000016, 0x400,
                0x620740B, 0x620743B),
    0x65093C0: ("user_filter", 0x4385BB, 0x100000016, 0x1200,
                0x6207575, 0x62075BE),
})

# The fifth map: zeroed at the initializer entry (0x6206ef5) and
# atexit-registered, no insert in the initializer.
EMPTY_MAP = 0x65094C0

INITIALIZER = 0x6206EF0
INSERT_HELPER = 0x5D405B0
PACK_GOT_SLOT_TYPE22_VER1 = 0x458F68
PACK_GOT_SLOT_TYPE22_VER3 = 0x4594E8

def _exact(value, bits, name):
    """Read a native field at exact width: bool/float spellings refuse,
    wide values wrap to the field width."""
    if type(value) is not int:
        raise ValueError(f"{name} must be an exact {bits}-bit integer")
    return value & ((1 << bits) - 1)


def _signed(value, bits, name):
    value = _exact(value, bits, name)
    return value - (1 << bits) if value >= (1 << (bits - 1)) else value


def _key_name(value):
    if type(value) is not str:
        raise ValueError("name must be a string")
    return value


def _pinned(name, expected):
    # MAP_ENTRIES pins the four OptionTypeInfo entries the initializer
    # inserts (key, pack, flags, sites), and
    # EMPTY_MAP/INITIALIZER/INSERT_HELPER/PACK_GOT_SLOT_* the recorded
    # map and pack-source addresses: rebound or deleted, another entry
    # table passed as the recorded initializer state.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value"
                         " (missing field or rebound)" % name)

def _pinned_constants():
    _pinned('MAP_ENTRIES', MappingProxyType({105944192: ('user_operator',
                     4506680,
                     4294967318,
                     1024,
                     102789314,
                     102789364),
         105944128: ('ttl', 4399806, 2, 0, 102789739, 102789844),
         105944064: ('user_filter_factory',
                     4521958,
                     12884901910,
                     1024,
                     102790155,
                     102790203),
         105944000: ('user_filter',
                     4425147,
                     4294967318,
                     4608,
                     102790517,
                     102790590)}))
    _pinned('EMPTY_MAP', 0x65094c0)
    _pinned('INITIALIZER', 0x6206ef0)
    _pinned('INSERT_HELPER', 0x5d405b0)
    _pinned('PACK_GOT_SLOT_TYPE22_VER1', 0x458f68)
    _pinned('PACK_GOT_SLOT_TYPE22_VER3', 0x4594e8)

def entry_for(map_addr: int) -> dict | None:
    """The single entry of the map, or None if the map is empty."""
    # The map address is a qword: wide spellings wrap, bool/float
    # spellings (which hash-equal the real address) refuse.
    _pinned_constants()
    map_addr = _exact(map_addr, 64, "map_addr")
    if map_addr not in MAP_ENTRIES:
        return None
    key, literal, pack, flags, insert, atexit = MAP_ENTRIES[map_addr]
    return {
        "key": key,
        "key_literal": literal,
        "pack": pack,
        "type": pack & 0xFFFFFFFF,
        "verification": pack >> 32,
        "flags": flags,
        "insert_site": insert,
        "atexit_site": atexit,
    }


def pack_source(map_addr: int) -> str:
    """Where the entry's pack comes from: the 'ttl' pack is immediate."""
    _pinned_constants()
    map_addr = _exact(map_addr, 64, "map_addr")
    if map_addr == 0x6509440:
        return "immediate"
    if map_addr == 0x6509400:
        return "got:0x4594e8"
    if map_addr in MAP_ENTRIES:
        return "got:0x458f68"
    raise KeyError(f"unknown map {map_addr:#x}")


def lookup(map_addr: int, key: str) -> bool:
    """Whether `key` is the entry the initializer inserted into the map."""
    _pinned_constants()
    entry = entry_for(map_addr)
    # An empty map reads no key; a present entry compares exact text.
    return entry is not None and entry["key"] == _key_name(key)


def ttl_has_own_pack_and_flags() -> bool:
    """The ttl entry carries its own pack/flags, not the others'."""
    _pinned_constants()
    entry = entry_for(0x6509440)
    assert entry is not None
    return (entry["pack"] == 0x2 and entry["flags"] == 0x0
            and entry["pack"] != MAP_ENTRIES[0x6509480][2]
            and entry["flags"] != MAP_ENTRIES[0x6509480][3])
