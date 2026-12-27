"""Observed #115 instruction fields. Independent of the compiler relocations."""
from oracle import ROUTES, check

# The direct names below are boundary roles. The matching body of the caller
# does not imply matching implementation of a callee.
ERROR = "drop_in_place$LT$resolver..Error"
TREE = "map..BTreeMap"
INTO = "map..IntoIter"
DYING = "10dying_next17h"
RING = "vec_deque..VecDeque"
MAP = "resolver..Map$LT$$u5b$u8"
PREPARED = "drop_in_place$LT$resolver..Prepared"
UNWIND = "_Unwind_Resume"

# Addresses of data references maintained by the dynamic loader.
LOCATION = {0x642fbc0: (0x43a956, 534, 47), 0x64a3718: (0x43a956, 534, 47),
            0x64a2068: (0x43a956, 161, 36), 0x648b990: (0x434c18, 11, 29)}
VTABLE = {0x648c5f8: 0x44e0810, 0x648c610: 0x46ef6d0}
GOT = {0x64dfb50: "memcmp", 0x64e5b38: 0x46aac00, 0x64e5fb8: 0x3ddbe40,
       0x64df4a0: 0x635de30, 0x64df830: 0x1680c10, 0x64df6a0: 0x1680c30,
       0x64df4c0: 0x1680cab}
SIZES = {"central": 4455, "timed": 4188, "recording": 4188}


def table(route):
    _, auth, walk, search, trade, _ = ROUTES[route]
    if route == "central":
        groups = [
            ((0xf3, 0x223), 9, 0x64dfb50, "memcmp"),
            ((0x273,), 4, search, "16binary_search_by17h"),
            ((0x2c0, 0xcff), 4, walk, "7reaches17h"),
            ((0x30a, 0xb20), 9, 0x64e5b38, "5asset17h"),
            ((0x379,), 9, 0x64e5fb8, "7prepare17h"),
            ((0x40a,), 4, trade, "5trade17h"),
            ((0x6e4,), 4, 0x2474d20, TREE),
            ((0x6fc, 0xff6, 0x10cc, 0x1110), 9, 0x64df4a0, "_rjem_sdallocx"),
            ((0x762, 0xb84, 0x1095, 0x1129), 4, 0x44e0810, ERROR),
            ((0x897,), 4, 0x23876e0, "9next_tree17h"),
            ((0x99d,), 4, 0x26dbd40, "12insert_entry17h"),
            ((0xc69,), 4, 0x243c970, "7present17h"),
            ((0xcdf,), 4, 0x2d9a810, "9has_vault17h"),
            ((0xd4b,), 4, 0x2dbf410, "6upsert17h"),
            ((0xd5d, 0x1141), 4, 0x2476150, TREE),
            ((0xf57,), 4, 0x2444c50, DYING),
            ((0xfcd,), 4, 0x2500360, RING),
            ((0x1018,), 4, 0x2481490, INTO),
            ((0x1024,), 2, 0x642fbc0, "anon."),
            ((0x102a,), 9, 0x64df830, "6option13unwrap_failed"),
            ((0x103a, 0x1068), 2, 0x7d3212, ".rodata."),
            ((0x1041, 0x106f), 2, 0x648c5f8, "rel.ro."),
            ((0x1048, 0x1076), 2, 0x648b990, "rel.ro."),
            ((0x1058, 0x1086), 9, 0x64df6a0, "6result13unwrap_failed"),
            ((0x10a0, 0x1131, 0x1161), 9, 0x64df4c0, "16panic_in_cleanup"),
            ((0x10d4, 0x1118, 0x115b), 4, 0x63f0a50, UNWIND),
            ((0x10e6,), 4, 0x25fa400, PREPARED),
            ((0x1153,), 4, 0x25f99f0, MAP),
        ]
    else:
        groups = [
            ((0x57, 0xb35), 4, auth, "5admit17h"),
            ((0xa8, 0xa42), 9, 0x64e5b38, "5asset17h"),
            ((0x168,), 9, 0x64e5fb8, "7prepare17h"),
            ((0x1f2,), 4, trade, "5trade17h"),
            ((0x469,), 4, 0x5246190, TREE),
            ((0x481, 0xea2, 0xfbf, 0x1003), 9, 0x64df4a0, "_rjem_sdallocx"),
            ((0x4ea, 0xaab, 0xf88, 0x101a), 4, 0x44e0810, ERROR),
            ((0xae2,), 4, 0x51d4920, "12insert_asset17h"),
            ((0xb89,), 4, 0x4dcfa90, "6upsert17h"),
            ((0xc09, 0xe07), 4, 0x51e1590, DYING),
            ((0xe7d,), 4, 0x585e980, RING),
            ((0xec1,), 4, 0x5253450, INTO),
            ((0xedd, 0xeef), 2, 0x64a3718, "anon."),
            ((0xefe, 0xf3b), 2, 0x64a2068, "anon."),
            ((0xee3, 0xef5, 0xf04, 0xf41), 9, 0x64df830, "6option13unwrap_failed"),
            ((0xf14, 0xf51), 2, 0x7d3212, ".rodata."),
            ((0xf1b, 0xf58), 2, 0x648c5f8, "rel.ro."),
            ((0xf22, 0xf5f), 2, 0x648b990, "rel.ro."),
            ((0xf32, 0xf6f), 9, 0x64df6a0, "6result13unwrap_failed"),
            ((0xf93, 0x1022, 0x1056), 9, 0x64df4c0, "16panic_in_cleanup"),
            ((0xfc7, 0x100b, 0x1050), 4, 0x63f0a50, UNWIND),
            ((0xfd9,), 4, 0x51c5e50, PREPARED),
            ((0x1036,), 4, 0x51c7ed0, TREE),
            ((0x1048,), 4, 0x51b6810, MAP),
        ]
    sites = {off: (kind, va, symbol) for offsets, kind, va, symbol in groups for off in offsets}
    check(len(sites) == sum(len(row[0]) for row in groups) == 46, "field census")
    return dict(sorted(sites.items()))
