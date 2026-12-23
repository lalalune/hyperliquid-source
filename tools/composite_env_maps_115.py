"""Model of the three CompositeEnvWrapper OptionTypeInfo maps (node #115).

Resolves merged PR #3950's open unknown: the contents of the three .bss
maps the CompositeEnvWrapper ctor registers with empty names. The static
initializer 0x5fe0760 inserts exactly one entry into each map; the record
pack at record+0xa0 carries (OptionType, OptionVerification) and the
flags live at record+0xa8.
"""
from __future__ import annotations

from types import MappingProxyType

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

# map address -> (group base, key, pack, flags, insert site, atexit site)
# Pinned .bss contents: read-only mappings, so no importer can
# rewrite a key/pack/flags/site before lookup/option_type read it
# (lookup already hands out a copy; the tables themselves were
# still mutable in place).
MAPS = MappingProxyType({
    0x6504C60: MappingProxyType({
        "group_base": "object+0x48 (Env*)",
        "key": "target",
        "key_literal": 0x44A390,
        "pack": 0x10000001A,
        "flags": 0x2000,
        "insert_site": 0x5FE0B4A,
        "atexit_site": 0x5FE0BEE,
    }),
    0x6504C20: MappingProxyType({
        "group_base": "object+0x28 (FileSystem shared_ptr)",
        "key": "file_system",
        "key_literal": 0x44B349,
        "pack": 0x100000016,
        "flags": 0x400,
        "insert_site": 0x5FE0D4B,
        "atexit_site": 0x5FE0D7F,
    }),
    0x6504BE0: MappingProxyType({
        "group_base": "object+0x38 (SystemClock shared_ptr)",
        "key": "clock",
        "key_literal": 0x4496D9,
        "pack": 0x100000016,
        "flags": 0x400,
        "insert_site": 0x5FE0ED1,
        "atexit_site": 0x5FE0F1A,
    }),
})

# The #3950 registration triples these maps belong to.
REGISTRATIONS_3950 = (
    MappingProxyType({"call_site": 0x5FD73CB, "name": "", "base": "object+0x48 (Env*)",
     "map": 0x6504C60}),
    MappingProxyType({"call_site": 0x5FD73F1, "name": "", "base": "object+0x28 (FileSystem shared_ptr)",
     "map": 0x6504C20}),
    MappingProxyType({"call_site": 0x5FD7417, "name": "", "base": "object+0x38 (SystemClock shared_ptr)",
     "map": 0x6504BE0}),
)

# Shared std::function callback pairs (GOT slot -> resolved target).
CALLBACK_PAIRS = (
    MappingProxyType({"got_slots": (0x64ED8D0, 0x64ED958),
     "resolved": (0x5FCC660, 0x5FD4C30)}),
    MappingProxyType({"got_slots": (0x64ED8C8, 0x64ED960),
     "resolved": (0x5FD5460, 0x5FD7470)}),
)

INSERT_HELPER = 0x5D405B0
MAP_DESTRUCTOR = 0x5D3F820
INITIALIZER = 0x5FE0760

def _pinned(name, expected):
    # DIGEST pins the captured node #115 image, MAPS
    # the three .bss option maps (key, key literal,
    # record pack, flags, insert/atexit sites) and
    # INSERT_HELPER/MAP_DESTRUCTOR/INITIALIZER the
    # 0x5d405b0/0x5d3f820/0x5fe0760 routines:
    # rebound, lookup spelled another key/pack/
    # flags for a map, or another image/routine as
    # this binding. (The tables are read-only in
    # place; the names themselves were not.)
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value" % name)

def _pinned_constants():
    _pinned('DIGEST', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301')
    _pinned('MAPS', MappingProxyType({0x6504c60: MappingProxyType({'group_base': 'object+0x48 (Env*)',
 'key': 'target',
 'key_literal': 4498320,
 'pack': 4294967322,
 'flags': 8192,
 'insert_site': 100535114,
 'atexit_site': 100535278}), 0x6504c20: MappingProxyType({'group_base': 'object+0x28 (FileSystem shared_ptr)',
 'key': 'file_system',
 'key_literal': 4502345,
 'pack': 4294967318,
 'flags': 1024,
 'insert_site': 100535627,
 'atexit_site': 100535679}), 0x6504be0: MappingProxyType({'group_base': 'object+0x38 (SystemClock shared_ptr)',
 'key': 'clock',
 'key_literal': 4495065,
 'pack': 4294967318,
 'flags': 1024,
 'insert_site': 100536017,
 'atexit_site': 100536090})}))
    _pinned('INSERT_HELPER', 0x5D405B0)
    _pinned('MAP_DESTRUCTOR', 0x5D3F820)
    _pinned('INITIALIZER', 0x5FE0760)




def decode_pack(pack: int) -> tuple[int, int]:
    """Split a record pack into (OptionType, OptionVerification).

    The pack is the qword at record+0xa0: type in the low dword,
    verification in the high dword; bits above 63 never read.
    """
    if type(pack) is not int:
        raise ValueError("pack must be an exact integer")
    pack &= (1 << 64) - 1
    return pack & 0xFFFFFFFF, pack >> 32


def _map_addr(map_addr):
    # Map addresses are pointers (qwords), read exactly: an int
    # subclass overriding __and__ must not alias another map.
    if type(map_addr) is not int:
        raise ValueError("map_addr must be an exact integer")
    return map_addr & ((1 << 64) - 1)


def option_type(map_addr: int) -> int:
    _pinned_constants()
    return decode_pack(MAPS[_map_addr(map_addr)]["pack"])[0]


def verification(map_addr: int) -> int:
    _pinned_constants()
    return decode_pack(MAPS[_map_addr(map_addr)]["pack"])[1]


def lookup(map_addr: int, key: str):
    """Return the entry dict for key in map, or None (one entry per map)."""
    _pinned_constants()
    if type(key) is not str:
        raise ValueError("key must be an exact string")
    entry = MAPS.get(_map_addr(map_addr))
    if entry is None or entry["key"] != key:
        return None
    # Hand out a copy: returning the stored dict let any caller
    # rewrite the pinned .bss map contents (key/pack/flags/sites)
    # for every later lookup, option_type and all_keys call.
    return dict(entry)


def all_keys() -> list[str]:
    _pinned_constants()
    return [m["key"] for m in MAPS.values()]
