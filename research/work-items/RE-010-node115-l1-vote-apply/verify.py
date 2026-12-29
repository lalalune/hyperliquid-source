#!/usr/bin/env python3
"""RE-010 #3924: node #115 l1 vote apply 0x2913750 (timed 0x50d3f40, recording 0x50d3530) on votes D, Q, C, P and G.

Static only. The pinned ELF is read and its instructions are interpreted by tools/x86_115.py; it is never executed.
See README.md for the claims. Every scenario of cases.tsv runs all three copies from entry to return on the same
exchange state, with the lookups, the setting writers, the global-vote arms I and A, the map and set inserts and
the hashing interpreted. Stubbed: the market halt (0x2bee760 / 0x54ca190 / 0x54c9c70, recorded), the allocator,
memcpy and bcmp.

Without --write the derived table must equal cases.tsv byte for byte; --write regenerates it and mutants.tsv.
Standard library only.

    python3 research/work-items/RE-010-node115-l1-vote-apply/verify.py [--write] [--no-mutants]
"""

import argparse
import hashlib
import importlib.util
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import HEAP_BASE, RAX, RCX, RDI, RDX, RSI, SHA256, Halt, Machine, decode_range, load_image  # noqa: E402

RECORD = ROOT / "research/work-items/RE-010-node115-vote-tracker-record/verify.py"
RECORD_SHA256 = "0bbea11ca028ecef4362874877c49b606a34dd45c9e7b058d493a27c21b4f19a"
TABLE, MUTANTS = HERE / "cases.tsv", HERE / "mutants.tsv"
NICHE, MIN, OK = 0x800000000000000D, 1 << 63, 0x1A2
D, Q, C, P, G = range(5)

# copy, apply, size, state shift, market halt, global-vote dispatcher, O arm, E arm
COPIES = (("central", 0x2913750, 2585, 0, 0x2BEE760, 0x28CD7A0, 0x2C59960, 0x2C51AB0),
          ("timed", 0x50D3F40, 2569, 0, 0x54CA190, 0x538CD30, 0x55CFE90, 0x55C1110),
          ("recording", 0x50D3530, 2569, 0xB70, 0x54C9C70, 0x5397B50, 0x55D1FF0, 0x55C1580))
SLOTS = {0x64E6A68: 0x446AF70, 0x64E69B8: 0x421A8B0, 0x64E4E58: 0x4308890, 0x64E6C18: 0x446B070,
         0x64E6C20: 0x449D7F0, 0x64E6AD8: 0x446B3F0, 0x64E6C28: 0x448D090, 0x64E5B38: 0x46AAC00,
         0x64E5ED0: 0x5800160, 0x64E6990: 0x43BC3D0, 0x64E62B0: 0x3EE33D0,
         0x64DF480: 0x6355830, 0x64DF498: 0x141E264, 0x64DF4A0: 0x635DE30, 0x64DF588: 0x635A7A0}
MEMCPY, BCMP, MEMCMP, MEMMOVE, MEMSET = 0x64DF508, 0x64DF9F8, 0x64DFB50, 0x64DF568, 0x64DF750
ALLOC, ALLOC_ERROR, FREE, REALLOC = 0x6355830, 0x141E264, 0x635DE30, 0x635A7A0
SET_VALUE, SET_MODE = 0x448C930, 0x448D090
OUT, VOTE, STATE, ARGS, AREA = (HEAP_BASE + o for o in (0x100, 0x200, 0x1000, 0x400, 0x10000))
ROW = 0x510
EMPTY_GROUP = 0x450150      # hashbrown's static empty control group


def load_record():
    data = RECORD.read_bytes()
    if hashlib.sha256(data).hexdigest() != RECORD_SHA256:
        raise SystemExit("vote-tracker-record harness changed")
    spec = importlib.util.spec_from_file_location("vote_tracker_record", RECORD)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


T = load_record()


def user(i):
    return bytes([i]) + bytes(range(0x50, 0x63))


# DEX rows: name (None is the main DEX), stored PDI, coins, settings gate (+0x408 == i64::MIN + 1), disabled byte
# (+0x468), settings: coin index -> (value, mode, time or None).
def dex(name, pdi, coins, scaled=True, disabled=0, settings=()):
    return dict(name=name, pdi=pdi, coins=coins, scaled=scaled, disabled=disabled, settings=dict(settings))


WHEN = (0x7E90000 | 0x6A1, 45296, 789)      # any non-zero date word
MAIN = dex(None, 0, ("BTC", "ETH", "abc:X"))
BASE = (MAIN, dex("abc", 1, ("abc:X", "abc:Y", "abc:Z")), dex("xyz", 2, ("xyz:X",), scaled=False), dex("e", 3, ()))
L = "l" * 100
SCENARIOS = []


def scenario(name, kind, text="", flag=1, who=0x33, dexes=BASE, names=(), members=()):
    SCENARIOS.append(dict(name=name, kind=kind, text=text, flag=flag, who=who, dexes=dexes, names=names,
                          members=members))


# D: one coin.
for text in ("BTC", "ETH", "abc:X", "abc:Y", "abc:Z", "xyz:X", "btc", "NOPE", "", "abc", "abc:", "abc:W", ":BTC", ":",
             "zzz:X", "ABC:X", "abc:X:Y", "xyz:Y", "e:X", "abc:X "):
    scenario("D_%s" % (text or "empty"), D, text)
scenario("D_length_100", D, L, dexes=(dex(None, 0, ("BTC", L)),))
scenario("D_length_101", D, L + "l", dexes=(dex(None, 0, ("BTC", L + "l")),))
scenario("D_length_100_unknown", D, "m" * 100)
scenario("D_first_dex_of_name", D, "abc:Q", dexes=(MAIN, dex("abc", 1, ("abc:X",)), dex("abc", 2, ("abc:Q",))))
scenario("D_first_coin_of_name", D, "abc:X", dexes=(MAIN, dex("abc", 1, ("abc:W", "abc:X", "abc:X"))))
scenario("D_disabled_dex", D, "abc:X", dexes=(MAIN, dex("abc", 1, ("abc:X",), disabled=2)))
scenario("D_no_colon_is_main", D, "abc", dexes=(dex(None, 0, ("abc",)), dex("abc", 1, ("abc:X",))))
# The stored PDI decides the asset: the row position does not.
scenario("D_stored_pdi_other_row", D, "abc:X", dexes=(MAIN, dex("abc", 2, ("abc:X",)), dex("xyz", 2, ("xyz:X",))))
scenario("D_stored_pdi_short_row", D, "abc:Y", dexes=(MAIN, dex("abc", 2, ("abc:X", "abc:Y")), dex("xyz", 2, ("x",))))
scenario("D_stored_pdi_missing_row", D, "abc:X", dexes=(MAIN, dex("abc", 7, ("abc:X",))))
scenario("D_stored_pdi_9989", D, "abc:X", dexes=(MAIN, dex("abc", 9989, ("abc:X",))))
scenario("D_stored_pdi_9990", D, "abc:X", dexes=(MAIN, dex("abc", 9990, ("abc:X",))))
# Q: the outcome user set.
for flag in (0, 1):
    for label, members in (("empty", ()), ("absent", (0x10, 0x40)), ("present", (0x10, 0x33, 0x40)), ("only", (0x33,)),
                           ("below", (0x40, 0x50)), ("above", (0x10, 0x20))):
        scenario("Q_%s_%d" % (label, flag), Q, flag=flag, members=members)
scenario("Q_zero_user", Q, who=None)
scenario("Q_full_leaf", Q, members=tuple(range(0x40, 0x4B)))
# C: token name -> canonical deployer.
NAMES = (("AAA", 0x10), ("HYPE", 0x20), ("ZZ", 0x30))
for text in ("HYPE", "A", "AB", "USDC", "ZZZZZZ", "A1"):
    scenario("C_%s" % text, C, text, names=NAMES)
scenario("C_into_empty", C, "HYPE")
scenario("C_same_value", C, "HYPE", who=0x20, names=NAMES)
for text in ("", "a", "hype", "1", "A1B", "SEVENCH", "A-", "abc:X", "HYPE1", "ABCDE1", "ABCDEF1"):
    scenario("C_bad_%s" % (text or "empty"), C, text, names=NAMES)
# P: disable or enable a DEX.
for flag in (0, 1):
    for text in ("abc", "xyz", "e", "", "zzz", "ABC", "abc:X"):
        scenario("P_%s_%d" % (text or "empty", flag), P, text, flag)
    for old in range(4):
        scenario("P_from_%d_%d" % (old, flag), P, "abc", flag,
                 dexes=(MAIN, dex("abc", 1, ("abc:X", "abc:Y"), disabled=old)))
    scenario("P_length_100_%d" % flag, P, L, flag, dexes=(MAIN, dex(L, 1, ("a", "b"))))
    scenario("P_length_101_%d" % flag, P, L + "l", flag, dexes=(MAIN, dex(L + "l", 1, ("a", "b"))))
scenario("P_stored_pdi", P, "abc", dexes=(MAIN, dex("abc", 5, ("a", "b", "c", "d", "e"))))
scenario("P_first_dex_of_name", P, "abc", dexes=(MAIN, dex("abc", 1, ("a",)), dex("abc", 2, ("b", "c"))))
# G: the fee scale of one coin.
# The gate and the current mode come from the row found by name, the write goes to the row of the asset id.
scenario("G_stored_pdi_main_0", G, "abc:X", 0, dexes=(MAIN, dex("abc", 0, ("abc:X",))))
scenario("G_stored_pdi_other_row_0", G, "abc:X", 0, dexes=(MAIN, dex("abc", 2, ("abc:X",)), dex("xyz", 2, ("xyz:X",))))
for flag in (0, 1):
    for text in ("abc:X", "abc:Y", "BTC", "xyz:X", "NOPE", "abc:W", "zzz:X", "", "abc:"):
        scenario("G_%s_%d" % (text or "empty", flag), G, text, flag)
    for mode in (0, 1, 2):
        for value in (0.0, 0.5, 1.0, 2.0, 3.0, 3.5, 10.0):
            for when in (None, WHEN):
                rows = {1: (value, mode, when)}
                scenario("G_%d_from_%d_%g_%s" % (flag, mode, value, "time" if when else "none"), G, "abc:Y", flag,
                         dexes=(MAIN, dex("abc", 1, ("abc:X", "abc:Y"), settings=rows)))
    many = {i: (0.5 + i, 2 if i % 2 else 0, WHEN) for i in range(6)}
    for i in (0, 3, 5):
        scenario("G_%d_many_%d" % (flag, i), G, "abc:%d" % i, flag,
                 dexes=(MAIN, dex("abc", 1, tuple("abc:%d" % j for j in range(7)), settings=many)))
    scenario("G_%d_many_new" % flag, G, "abc:6", flag,
             dexes=(MAIN, dex("abc", 1, tuple("abc:%d" % j for j in range(7)), settings=many)))
    scenario("G_%d_length_101" % flag, G, L + "l", flag, dexes=(dex(None, 0, (L + "l",)),))

HEADER = "scenario\tvariant\ttext\tflag\tuser\tdexes\tnames\tmembers\treply\thalts\tdisabled\tscales\tscales_after\tnames_after\tmembers_after"
SET = dict(keys=0x8, kstride=0x14, vals=0x0, vstride=0x0, len=0xE6, edges=0xE8, parent=0x0, pidx=0xE4, leaf=0xE8,
           internal=0x148)
NAME_ROW = 0x30
# Interpreted callees (each an exact FDE start; main() prints the sizes). Every other call halts the run.
REAL = frozenset((
    0x43CD290, 0x446AF70, 0x446B070, 0x446B3F0, 0x421A8B0, 0x4308890, 0x44E0810,        # char search, DEX and coin
    0x2C4FCD0, 0x55BD6B0, 0x55BD550, 0x22B3160, 0x5ACC8C0,                              # coin parsers, asset ranges
    0x47172C0, 0x449D7F0, 0x448D090, 0x448C930, 0x3ED2910, 0x3ED6200, 0x3EC87B0, 0x3EC9590, 0x3EE33D0, 0x4718320,
    0x3DDD030, 0x43BC3D0, 0x43BD550,                                                    # settings map
    0x28CD7A0, 0x538CD30, 0x5397B50, 0x46AAC00, 0x46AA570, 0x46EC470,                   # global-vote arms, asset id
    0x243CC80, 0x243F0E0, 0x26DC590, 0x24CB9E0, 0x24BF7A0, 0x24DE5F0, 0x1D5D520, 0x51D3200, 0x51D7600, 0x45927A0,
    0x4D317E0, 0x57ED5E0, 0x57FC670, 0x5800160, 0x5818410,                              # address set
    0x2DC7AD0, 0x4DD59A0, 0x1C64F90, 0x1D51F20, 0x4C39500, 0x4D17720))                  # name map


def read_set(m, at):
    r = m.memory.read
    out = []

    def walk(n, h):
        count = r(n + SET["len"], 2)
        for i in range(count + 1):
            if h:
                walk(r(n + SET["edges"] + 8 * i, 8), h - 1)
            if i < count:
                out.append(m.memory.bytes_at(n + 8 + 0x14 * i, 20))
    if r(at, 8):
        walk(r(at, 8), r(at + 8, 8))
    if len(out) != r(at + 0x10, 8):
        raise Halt("set length")
    return out


def string(heap, at, text):
    raw = text.encode()
    ptr = heap.take(len(raw), 0) if raw else 1
    if raw:
        heap.m.memory.put_bytes(ptr, raw)
    for i, value in enumerate((len(raw), ptr, len(raw))):
        heap.m.memory.write(at + 8 * i, 8, value)
    return ptr if raw else 0


def run(image, copy, sc, patches=None, seen=None):
    label, start, _, shift, halt, _, o_arm, e_arm = copy
    m = Machine(image, patches)
    m.memory.reset()
    m.step_limit = 400000
    mem, w, r = m.memory, m.memory.write, m.memory.read
    heap = T.Heap(m)
    log = dict(halts=[], freed=[], live={})

    def alloc(mm):
        size = mm.regs[RDI]
        at = heap.take(size, 0x4D)
        log["live"][at] = size
        mm.regs[RAX] = at

    def free(mm):
        at, size = mm.regs[RDI], mm.regs[RSI]
        if log["live"].pop(at, None) != size:
            raise Halt("free of %#x with size %d" % (at, size))

    def realloc(mm):
        old, size = mm.regs[RDI], mm.regs[RSI]
        count = log["live"].pop(old)
        at = heap.take(size, 0x4D)
        mem.copy(at, old, min(count, size))
        log["live"][at] = size
        mm.regs[RAX] = at

    def stop(what):
        def hook(mm):
            raise Halt(what)
        return hook

    def memcpy(mm):
        mem.copy(mm.regs[RDI], mm.regs[RSI], mm.regs[RDX])
        mm.regs[RAX] = mm.regs[RDI]

    def memcmp(mm):
        n = mm.regs[RDX]
        a, b = (mem.bytes_at(mm.regs[reg], n) if n else b"" for reg in (RDI, RSI))
        mm.regs[RAX] = 0 if a == b else (1 if a > b else (1 << 64) - 1)

    def memset(mm):
        mem.put_bytes(mm.regs[RDI], bytes([mm.regs[RSI] & 0xFF]) * mm.regs[RDX])
        mm.regs[RAX] = mm.regs[RDI]

    def halted(mm):
        if mm.regs[RDI] != STATE:
            raise Halt("market halt state")
        log["halts"].append((mm.regs[RSI], flags(mm)))

    imports = {slot: 0x7700000000 + slot for slot in (MEMCPY, BCMP, MEMCMP, MEMMOVE, MEMSET)}
    mem.statics.update(SLOTS)
    mem.statics.update(imports)
    m.calls = {halt: halted, o_arm: stop("O arm"), e_arm: stop("E arm")}
    m.slots = {ALLOC: alloc, ALLOC_ERROR: stop("allocation error"), FREE: free, REALLOC: realloc,
               imports[MEMCPY]: memcpy, imports[MEMMOVE]: memcpy,
               imports[BCMP]: memcmp, imports[MEMCMP]: memcmp,
               imports[MEMSET]: memset}
    m.real = REAL

    # Exchange state: DEX rows at +0x7c0, names at +0x338, outcome users at +0xb78 (recording copy: +0xb70 more
    # for the first and the last).
    mem.put_bytes(STATE, bytes(0x4D00))
    dexes = sc["dexes"]
    rows = heap.take(ROW * len(dexes), 0)
    for i, value in enumerate((len(dexes), rows, len(dexes))):
        w(STATE + shift + 0x7C0 + 8 * i, 8, value)
    disabled_at = []
    setup = Machine(image)
    setup.memory = mem
    setup.slots, setup.real = m.slots, REAL
    for i, d in enumerate(dexes):
        row = rows + ROW * i
        coins = heap.take(0x20 * len(d["coins"]) or 8, 0x31)
        for j, coin in enumerate(d["coins"]):
            string(heap, coins + 0x20 * j, coin)
        for j, value in enumerate((len(d["coins"]), coins, len(d["coins"]))):
            w(row + 8 * j, 8, value)
        w(row + 0x50, 8, d["pdi"])
        disabled_at.append(row + 0x468)
        w(row + 0x468, 1, d["disabled"])
        if d["name"] is None:
            w(row + 0x378, 8, MIN)
            continue
        w(row + 0x378, 8, 0)
        schema = heap.take(0x100, 0x32)
        string(heap, schema, d["name"])
        w(row + 0x4A0, 8, schema)
        w(row + 0x408, 8, MIN + 1 if d["scaled"] else 0)
        # An empty IndexMap: no entries, the static empty control group, hash keys.
        for offset, value in ((0x3C0, 0), (0x3C8, 8), (0x3D0, 0), (0x3D8, EMPTY_GROUP), (0x3E0, 0), (0x3E8, 0),
                              (0x3F0, 0), (0x3F8, 0x0123456789ABCDEF), (0x400, 0xFEDCBA9876543210)):
            w(row + offset, 8, value)
        # The target's own writer fills the map: 0x448c930(out, dex, asset, mode, &time) with the value in xmm0.
        for coin, (value, mode, when) in d["settings"].items():
            mem.put_bytes(ARGS, struct.pack("<III", *(when or (0, 0, 0))))
            setup.xmm[0] = struct.unpack("<Q", struct.pack("<d", value))[0]
            setup.step_limit = 100000
            setup.run(SET_VALUE, {RDI: OUT, RSI: row, RDX: 10000 * d["pdi"] + coin, RCX: mode, 8: ARGS})
            if r(OUT, 2) != OK:
                raise Halt("settings setup")

    def flags(_):
        return "".join("%d" % r(at, 1) for at in disabled_at)

    def scales():
        out = []
        for i, d in enumerate(dexes):
            if d["name"] is None:
                continue
            row = rows + ROW * i
            entries, count = r(row + 0x3C8, 8), r(row + 0x3D0, 8)
            for at in range(entries, entries + 0x30 * count, 0x30):
                value = struct.unpack("<d", mem.bytes_at(at, 8))[0]
                out.append((i, r(at + 0x28, 8), "%r/%d/%s" % (value, r(at + 8, 1),
                                                              "time" if r(at + 0x10, 4) else "none")))
        return ",".join("%d.%d=%s" % row for row in sorted(out)) or "-"

    items = []
    for name, value in sorted(sc["names"]):
        key = heap.take(0x20, 0)
        string(heap, key, name)
        items.append((mem.bytes_at(key, 0x18), user(value) + b"\x35" * 4))
    if items:
        T.put_map(heap, STATE + 0x338, "rows_wrapped", items, None, NAME_ROW)
    else:
        w(STATE + 0x340, 8, 8)
    if sc["members"]:
        root, height = T.build_tree(heap, [(user(i), b"") for i in sorted(sc["members"])], SET)
        for i, value in enumerate((root, height, len(sc["members"]))):
            w(STATE + shift + 0xB78 + 8 * i, 8, value)

    # The vote.
    who = bytes(20) if sc["who"] is None else user(sc["who"])
    mem.put_bytes(VOTE, b"\xC5" * 0xB0)
    w(VOTE, 8, NICHE + sc["kind"])
    if sc["kind"] == Q:
        w(VOTE + 8, 1, sc["flag"])
        mem.put_bytes(VOTE + 9, who)
    else:
        ptr = string(heap, VOTE + 8, sc["text"])
        if ptr:
            log["live"][ptr] = len(sc["text"])
        if sc["kind"] == C:
            mem.put_bytes(VOTE + 0x20, who)
        else:
            w(VOTE + 0x20, 1, sc["flag"])
    mem.put_bytes(OUT, b"\xEE" * 0x70)
    before = flags(m), scales()
    text_ptr = ptr if sc["kind"] != Q else 0
    ret = m.run(start, {RDI: OUT, RSI: VOTE, RDX: STATE})
    if seen is not None:
        seen |= m.seen
    if ret != OUT:
        raise Halt("return value is not the reply pointer")
    word = r(OUT, 2)
    if word == OK:
        reply = "ok"
    elif word == 0x68:
        size = r(OUT + 0x18, 8)
        reply = "0x68:%s" % (mem.bytes_at(r(OUT + 0x10, 8), size).decode() if size else "")
    elif word in (0x64, 0x154):
        reply = "%#x:%d" % (word, r(OUT + 8, 8))
    else:
        reply = "%#x" % word
    # The vote's text is freed on every path, except that a stored name moves into the map.
    if text_ptr and (text_ptr in log["live"]) != (sc["kind"] == C and text_ptr in name_ptrs(m, r)):
        raise Halt("vote text ownership")
    names = []
    for k, v in T.read_map(m, STATE + 0x338, None, NAME_ROW, 0x18):
        names.append("%s=%s" % (mem.bytes_at(r(k + 8, 8), r(k + 0x10, 8)).decode(), tag(mem.bytes_at(v, 20))))
    members = [tag(a) for a in read_set(m, STATE + shift + 0xB78)]
    return [sc["name"], "DQCPG"[sc["kind"]], sc["text"] or "-", str(sc["flag"]), tag(who),
            show(dexes), pairs(sc["names"]), ",".join("%02x" % i for i in sorted(sc["members"])) or "-", reply,
            ",".join("%d@%s" % h for h in log["halts"]) or "-", "%s>%s" % (before[0], flags(m)),
            before[1], scales(), ",".join(names) or "-", ",".join(members) or "-"]


def name_ptrs(m, r):
    return [r(k + 8, 8) for k, _ in T.read_map(m, STATE + 0x338, None, NAME_ROW, 0x18)]


def tag(a):
    if a == bytes(20):
        return "zero"
    if a[1:] != user(0)[1:]:
        raise Halt("address bytes")
    return "%02x" % a[0]


def pairs(names):
    return ",".join("%s=%02x" % p for p in sorted(names)) or "-"


def show(dexes):
    return "|".join("%s;%d;%s;%s" % ("*" if d["name"] is None else d["name"], d["pdi"], "+".join(d["coins"]),
                                     "scaled" if d["scaled"] else "fixed") for d in dexes)


def table(image, copy, patches=None, only=None, seen=None):
    lines = [HEADER]
    for sc in SCENARIOS:
        if only is not None and sc["name"] not in only:
            continue
        try:
            lines.append("\t".join(run(image, copy, sc, patches, seen)))
        except Halt as e:
            lines.append("%s\thalt:%s" % (sc["name"], e))
    return "\n".join(lines) + "\n"


# One scenario or more per path; used for the mutants.
SAMPLE = frozenset((
    "D_ETH", "D_abc:Y", "D_empty", "D_abc:W", "D_zzz:X", "D_length_100", "D_length_101", "D_stored_pdi_9989",
    "D_stored_pdi_9990", "Q_absent_1", "Q_present_0", "C_HYPE", "C_A", "C_bad_a", "C_bad_empty", "P_abc_1", "P_e_1",
    "P_empty_1", "P_from_2_0", "P_zzz_0", "P_length_100_1", "P_length_101_1", "G_abc:X_0", "G_abc:Y_1",
    "G_xyz:X_0", "G_BTC_0", "G_NOPE_1", "G_empty_0", "G_1_from_2_10_time", "G_0_from_2_10_time",
    "G_1_from_0_10_time", "G_0_from_0_10_time", "G_1_length_101", "G_stored_pdi_main_0"))


def mutants(image, copy, good):
    """Flip every conditional jump of one apply body that the scenarios reach."""
    label, start, size = copy[:3]
    seen = set()
    base = table(image, copy, only=SAMPLE, seen=seen)
    rows = []
    for row in decode_range(image, start, start + size):
        if row.op != "jcc":
            continue
        if row.va not in seen:
            rows.append((label, row.va, "unreached"))
            continue
        at = row.va + (1 if image.blob[image.offset(row.va)] == 0x0F else 0)
        flipped = image.blob[image.offset(at)] ^ 1
        changed = table(image, copy, {at: flipped}, SAMPLE) != base
        rows.append((label, row.va, "killed" if changed else "SURVIVED"))
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--no-mutants", action="store_true")
    args = ap.parse_args()
    image = load_image()
    print("target", SHA256)
    relative = image.relative()
    for slot, target in SLOTS.items():
        if relative.get(slot) != target:
            raise SystemExit("slot %#x -> %#x, expected %#x" % (slot, relative.get(slot, 0), target))
    for start, size in [(c[1], c[2]) for c in COPIES] + [(va, None) for va in sorted(REAL)]:
        s, e = image.exact_fde(start)
        if s != start or size not in (None, e - s):
            raise SystemExit("FDE %#x: %#x..%#x" % (start, s, e))
    print("%d apply bodies and %d interpreted callees are exact FDE starts" % (len(COPIES), len(REAL)))
    tables = {c[0]: table(image, c) for c in COPIES}
    good = tables["central"]
    if "halt:" in good:
        raise SystemExit("halted:\n" + "\n".join(x for x in good.splitlines() if "halt:" in x))
    for label, text in tables.items():
        if text != good:
            raise SystemExit("%s differs from central" % label)
    print("%d scenarios, identical in the three copies" % len(SCENARIOS))
    if args.write:
        TABLE.write_text(good, encoding="utf-8")
    elif TABLE.read_text(encoding="utf-8") != good:
        raise SystemExit("cases.tsv differs from the derived table")
    if not args.no_mutants:
        rows = [row for c in COPIES for row in mutants(image, c, good)]
        text = "copy\taddress\tresult\n" + "".join("%s\t%#x\t%s\n" % row for row in rows)
        if args.write:
            MUTANTS.write_text(text, encoding="utf-8")
        elif MUTANTS.read_text(encoding="utf-8") != text:
            raise SystemExit("mutants.tsv differs from the derived table")
        kinds = [row[2] for row in rows]
        print("conditional jumps: %d, killed %d, unreached %d, survived %d" % (
            len(rows), kinds.count("killed"), kinds.count("unreached"), kinds.count("SURVIVED")))
        if "SURVIVED" in kinds:
            raise SystemExit("a reached mutant survived")
    print("PASS")


if __name__ == "__main__":
    main()
