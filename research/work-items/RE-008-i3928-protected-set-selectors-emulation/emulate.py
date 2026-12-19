#!/usr/bin/env python3
"""Run the node #115 chain-set selectors and their staking consumers on target bytes (issue #3928).

Reads artifacts/node/115/hl-node (SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301) and interprets it with
tools/x86_115.py. The binary is never executed.

Part 1 runs selector A 0x46f3fc0 (slot 0x64e5be8) and selector B 0x46f40b0 (slot 0x64e7e80) for
chain bytes 0..3 from the file state of the five lazy statics 0x64fdb30..0x64fdbd0 (state word 3),
so Once::call 0x5c87d50, the closure 0x46dc4d0 and the initialisers with their B-tree callees run
on target bytes. The resulting BTreeSet<[u8; 20]> is walked in emulated memory.

Part 2 runs the jailing body 0x3c3c260 arm 0 (manual unjail) and arm 2 (vote to jail) with the
real selector A and the real owner-to-signer collector 0x451d7f0 over a +0xd0 record ring.

Part 3 runs jail_validator 0x3c35a10 up to 0x3c35b0d, where the selected set is on its stack.

Part 4 decodes every selector use inside a staking FDE and classifies it as A or B.

    python3 emulate.py            # re-derive vectors.tsv, compare it, run the byte controls
    python3 emulate.py --write    # rewrite vectors.tsv
"""
from __future__ import annotations

import argparse
import importlib.util
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402
from x86_115 import HEAP_BASE, R8, R9, RAX, RCX, RDI, RDX, RSI, RSP, SHA256, Halt, Machine, load_image  # noqa: E402


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, HERE.parent / rel)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# Layout helpers and the arm-0 Python mirror (pinned by that packet's MANIFEST).
jb = _load("jailing_body_emulation", "RE-008-i3928-jailing-body-emulation/emulate.py")

VECTORS = HERE / "vectors.tsv"
HEADER = "part\tcase\tinputs\tresult\tdetail"
MIN = 1 << 63
SEL_A, SEL_B = 0x46F3FC0, 0x46F40B0
SLOT_A, SLOT_B, SLOT_ONCE = 0x64E5BE8, 0x64E7E80, 0x64DF9F0
ONCE, CALL_MUT, VTABLE = 0x5C87D50, 0x46DC4D0, 0x6493680
DATA = (0x64FDB30, 0x64FDBD0)        # five 32-byte LazyLock statics in .data
STATIC = {0x64FDB30: 0x46E83C0, 0x64FDB50: 0x46E7FF0, 0x64FDB70: 0x46E87C0, 0x64FDB90: 0x46E7EC0,
          0x64FDBB0: 0x46E8B90}
PANIC = 0x1680E80                    # GOT 0x64df6b8; &str "invalid chain" at 0x7de6a6
BODY = (0x3C3C260, 0x3C3CFB1)
JAIL = (0x3C35A10, 0x3C35FDB)
JAIL_STOP = 0x3C35B0D                # first instruction after the set descriptor is on the stack

# Executed on target bytes; every start is checked against its exact FDE.
REAL = {
    SEL_A: "selector A (slot 0x64e5be8)",
    SEL_B: "selector B (slot 0x64e7e80)",
    ONCE: "std Once::call (slot 0x64df9f0)",
    CALL_MUT: "LazyLock closure call_mut (vtable 0x6493680 +0x20)",
    0x46E7FF0: "initialiser of static 0x64fdb50",
    0x46E83C0: "initialiser of static 0x64fdb30",
    0x46E87C0: "initialiser of static 0x64fdb70",
    0x46E7EC0: "initialiser of static 0x64fdb90 (clone of 0x64fdb30 plus one key)",
    0x37090E0: "BTreeMap VacantEntry::insert_entry",
    0x34BD400: "B-tree leaf insert / split",
    0x391C6A0: "BTreeMap clone subtree",
    0x451DE70: "BTreeSet from chained iterator",
    0x3DD0D70: "Vec from iterator (keys)",
    0x3D3B560: "B-tree iterator step (clone source)",
    0x39094E0: "drop of the cloned tree's IntoIter",
    0x436EBB0: "stable sort of 20-byte keys",
    0x3547170: "insertion sort tail",
    0x3595C90: "B-tree bulk_push",
}
# Added for parts 2 and 3 (found by running; recorded in check_static).
REAL_BODY = {
    0x451D7F0: "owner keys -> signer BTreeSet (filter_map + collect)",
    0x3DBB170: "Vec<[u8; 20]> from the filter_map iterator",
    0x37C5980: "BTreeSet iterator next",
    0x3CED0F0: "+0xd0 lookup of an owner's record",
    0x4554CB0: "ring search over +0xd0 rows",
    0x3D08DF0: "drop of the temporary iterator state",
    0x3D6F520: "arm 2: project the (empty) vote map to rows",
    0x3905A40: "arm 2: drop of the projected rows",
}


SEEN = set()


class Panic(Exception):
    pass


class Stop(Exception):
    pass


class Harness:
    """A Machine whose .data window 0x64fdb30..0x64fdbd0 is writable and starts at file state."""

    def __init__(self, image, patches=None, body=None):
        m = Machine(image, patches=patches)
        if body is not None:
            m = body
        if not patches:
            m.seen = SEEN
        m.step_limit = 5_000_000
        rel = image.relative()
        m.memory.statics.update(rel)
        self.region = bytearray(image.blob[image.offset(DATA[0]):image.offset(DATA[1])])
        for at in range(*DATA, 8):
            if at in rel:
                self.region[at - DATA[0]:at - DATA[0] + 8] = rel[at].to_bytes(8, "little")
        orig = m.memory.locate

        def locate(at, count):
            if DATA[0] <= at and at + count <= DATA[1]:
                return self.region, at - DATA[0]
            return orig(at, count)
        m.memory.locate = locate
        self.alloc = jb.Bump(HEAP_BASE + 0x1000)
        self.allocs = 0
        m.memory.statics[0x64F01D8] = 0          # shared OnceLock already initialised (as jb.machine)
        m.memory.statics[0x64DFB50] = jb.FAKE_MEMCMP
        m.slots[jb.FAKE_MEMCMP] = jb.memcmp
        m.memory.statics[0x64DF568] = m.memory.statics[0x64DF508] = jb.FAKE_MEMMOVE
        m.slots[jb.FAKE_MEMMOVE] = jb.memmove
        m.slots[0x6355830] = self.malloc
        m.slots[0x635DE30] = lambda mach: None
        m.slots[PANIC] = self.panic
        m.real = frozenset(REAL)
        self.m = m

    def malloc(self, m):
        at = self.alloc(m.regs[RDI])
        self.allocs += 1
        m.memory.put_bytes(at, bytes(m.regs[RDI]))
        m.regs[RAX] = at

    def panic(self, m):
        raise Panic(m.memory.bytes_at(m.regs[RDI], m.regs[RSI] >> 1).decode())

    def state_words(self):
        return {"%#x" % (s + 0x18): self.m.memory.read(s + 0x18, 4) for s in STATIC}


def walk(mem, root, height):
    keys = []

    def rec(node, h):
        n = mem.read(node + 0xE6, 2)
        for i in range(n + 1):
            if h:
                rec(mem.read(node + 0xE8 + 8 * i, 8), h - 1)
            if i < n:
                keys.append(mem.bytes_at(node + 8 + 20 * i, 20))
    if root:
        rec(root, height)
    return keys


def set_at(mem, at):
    root, height, n = struct.unpack("<QQQ", mem.bytes_at(at, 24))
    keys = walk(mem, root, height)
    assert len(keys) == n and keys == sorted(set(keys)), "set at %#x: %d keys, len %d" % (at, len(keys), n)
    return keys


# ---------------------------------------------------------------- part 1: selectors

def run_selectors(image, patches=None):
    rows = []
    for entry, name in ((SEL_A, "A"), (SEL_B, "B")):
        for chain in range(4):
            h = Harness(image, patches)
            outs = []
            try:
                for _ in range(2):
                    outs.append(h.m.run(entry, {RDI: chain}))
            except Panic as p:
                rows.append(("selector", "%s_chain%d" % (name, chain), "entry=%#x;chain=%d" % (entry, chain),
                             "panic:" + str(p), "allocs=%d" % h.allocs))
                continue
            keys = set_at(h.m.memory, outs[0])
            assert outs[0] == outs[1], "second call returned another static"
            done = ",".join("%s=%d" % kv for kv in sorted(h.state_words().items()) if kv[1] != 3)
            rows.append(("selector", "%s_chain%d" % (name, chain), "entry=%#x;chain=%d" % (entry, chain),
                         "static=%#x;len=%d" % (outs[0], len(keys)),
                         "keys=%s;completed=%s;allocs=%d" % ("+".join(k.hex() for k in keys), done, h.allocs)))
    # One machine: A(3) first, then B(3) must clone the already-built 0x64fdb30 without re-running it.
    h = Harness(image, patches)
    a = h.m.run(SEL_A, {RDI: 3})
    first = h.allocs
    b = h.m.run(SEL_B, {RDI: 3})
    ka, kb = set_at(h.m.memory, a), set_at(h.m.memory, b)
    extra = sorted(set(kb) - set(ka))
    rows.append(("selector", "A_then_B_chain3", "A(3);B(3)", "static=%#x,%#x" % (a, b),
                 "B_minus_A=%s;A_minus_B=%d;allocs=%d+%d" % ("+".join(k.hex() for k in extra),
                                                         len(set(ka) - set(kb)), first, h.allocs - first)))
    return rows


# ---------------------------------------------------------------- part 2: jailing body

S, T = jb.addr(0x55), jb.addr(0x77)
KEYS = {
    "mainnet0": bytes.fromhex("5ac99df645f3414876c816caa18b2d234024b487"),
    "wrapper": bytes.fromhex("66be52ec79f829cc88e5778a255e2cb9492798fd"),
    "sandbox0": bytes.fromhex("7db9972a235370a311d0ae3dfc545a954c786599"),
    "testnet0": bytes.fromhex("172054cfc01b32effe0bf6af7a15b36e1ad730b3"),
    "plain": jb.addr(0x70),
}


def records(h, st, rows):
    """+0xd0 validator records: L1Map ring of 0x70-byte rows, owner at +0, signer at +0x54."""
    out = []
    for owner, signer in sorted(rows):
        rec = bytearray(0x70)
        rec[0:20] = owner
        rec[0x54:0x68] = signer
        out.append(bytes(rec))
    h.m.memory.put_bytes(st + 0xD0, jb.ring(h.m, h.alloc, out, 0x70, 8))


def body_harness(image, patches):
    h = Harness(image, patches)
    h.m.real = frozenset(set(REAL) | set(REAL_BODY) | set(jb.REAL) | {BODY[0]})
    h.m.calls[0x392EA10] = lambda mach: None        # drop of the collected signer set
    h.seen_sets = []
    return h


def unjail_cases():
    for chain in (1, 2, 3):
        for owner in ("mainnet0", "wrapper", "sandbox0", "testnet0", "plain"):
            yield "chain%d_%s" % (chain, owner), chain, owner


def run_unjail(image, patches=None):
    rows = []
    now = jb.NOW
    for name, chain, owner in unjail_cases():
        h = body_harness(image, patches)
        m, alloc = h.m, h.alloc
        st = alloc(0x300)
        m.memory.put_bytes(st, bytes(0x300))
        records(h, st, [(KEYS[owner], S), (jb.addr(0x10), jb.addr(0x11))])
        m.memory.put_bytes(st + 0x1E8, jb.ring(m, alloc, [], 0x38, 4))
        jroot = jb.set_leaf(m, alloc, [S])
        m.memory.put_bytes(st + 0x180, struct.pack("<QQQ", jroot, 0, 1))
        m.memory.put_bytes(st + 0x1A8, jb.ring(m, alloc, [], 0x20, 4))
        last = (now[0], now[1] - 10, 0)               # inside the 300 s manual-unjail cooldown
        m.memory.put_bytes(st + 0x1C8, jb.ring(m, alloc, [S + jb.time_bytes(last)], 0x20, 4))
        out, tnow, sig, act = alloc(0x20), alloc(16), alloc(32), alloc(0x30)
        m.memory.put_bytes(out, bytes(0x20))
        m.memory.put_bytes(tnow, jb.time_bytes(now))
        m.memory.put_bytes(sig, S)
        m.memory.put_bytes(act, bytes(0x30))
        m.run(BODY[0], {RDI: out, RSI: st, RDX: chain, RCX: tnow, R8: sig, R9: act})
        status = m.memory.read(out, 2)
        jailed = jb.read_set_leaf(m, jroot)
        rows.append(("unjail", name, "chain=%d;owner=%s;signer=55;other=10:11;jailed=55;last=now-10s" % (chain, KEYS[owner].hex()),
                     "%#x" % status, "jailed=%s" % ("+".join("%02x" % k[0] for k in jailed) or "-")))
    return rows


def run_vote(image, patches=None):
    rows = []
    for name, chain, owner in unjail_cases():
        h = body_harness(image, patches)
        m, alloc = h.m, h.alloc
        st = alloc(0x300)
        m.memory.put_bytes(st, bytes(0x300))
        records(h, st, [(KEYS[owner], T), (jb.addr(0x10), S)])
        m.memory.put_bytes(st + 0x1E8, jb.ring(m, alloc, [], 0x38, 4))
        inserted = []
        pair = alloc(16)
        m.calls[0x3BE6F50] = lambda mach, p=pair: (mach.regs.__setitem__(RAX, p),
                                                  mach.__setattr__("keep_rdx", True),
                                                  mach.regs.__setitem__(RDX, p))
        m.slots[0x4224B30] = lambda mach: mach.memory.put_bytes(mach.regs[RDI], bytes(32))

        def insert(mach):
            inserted.append(mach.memory.bytes_at(mach.regs[RDX], 20))
            mach.memory.write(mach.regs[RDI], 8, 0)
        m.calls[0x368FA30] = insert
        m.calls[0x3D05970] = lambda mach: None
        m.calls[0x3676A30] = lambda mach: mach.memory.write(mach.regs[RDI], 8, MIN)
        out, tnow, sig, act = alloc(0x20), alloc(16), alloc(32), alloc(0x30)
        m.memory.put_bytes(out, bytes(0x20))
        m.memory.put_bytes(tnow, jb.time_bytes(jb.NOW))
        m.memory.put_bytes(sig, S)
        m.memory.put_bytes(act, b"\x02" + T + bytes(3) + jb.time_bytes((738_000, 0, 0)) + bytes(0x0C))
        m.run(BODY[0], {RDI: out, RSI: st, RDX: chain, RCX: tnow, R8: sig, R9: act})
        status = m.memory.read(out, 2)
        rows.append(("vote", name, "chain=%d;target_owner=%s;target=77;voter=55;other=10:55" % (chain, KEYS[owner].hex()),
                     "%#x" % status, "vote" if inserted else "no_vote"))
    return rows


# ---------------------------------------------------------------- part 3: jail_validator selection

class StopMachine(Machine):
    def step(self, row):
        if row.va == JAIL_STOP:
            sp = self.regs[RSP]
            root, height = self.memory.read(sp + 0xD8, 8), self.memory.read(sp + 0xE0, 8)
            raise Stop(walk(self.memory, root, height) if self.memory.read(sp + 0xC8, 8) else [])
        return super().step(row)


def run_jail_selection(image, patches=None):
    rows = []
    for chain in range(4):
        h = Harness(image, patches, body=StopMachine(image, patches=patches))
        h.m.real = frozenset(set(REAL) | {JAIL[0]})
        st = h.alloc(0x300)
        h.m.memory.put_bytes(st, bytes(0x300))
        sig, until = h.alloc(32), h.alloc(16)
        h.m.memory.put_bytes(sig, S)
        h.m.memory.put_bytes(until, bytes(16))
        try:
            h.m.run(JAIL[0], {RDI: st, RSI: chain, RDX: sig, RCX: until})
            raise Halt("0x3c35a10 returned before %#x" % JAIL_STOP)
        except Panic as p:
            rows.append(("jail_validator", "chain%d" % chain, "chain=%d" % chain, "panic:" + str(p), "-"))
        except Stop as s:
            keys = s.args[0]
            rows.append(("jail_validator", "chain%d" % chain, "chain=%d" % chain, "len=%d" % len(keys),
                         "keys=%s" % "+".join(k.hex() for k in keys)))
    return rows


# ---------------------------------------------------------------- part 4: static site census

# Staking FDEs (RE-008 inventory) and the selector uses RE-015 lists inside them.
SITES = [
    (0x3C3A634, (0x3C3A3F0, 0x3C3A6F2), "c_staking +0xd0 owner scan", "A"),
    (0x3C3A776, (0x3C3A700, 0x3C3ADF5), "validate_profile (private-IP exemption)", "A"),
    (0x3C3C5AB, BODY, "jailing body arm 2: vote target exemption", "A"),
    (0x3C3CC04, BODY, "jailing body arm 0: manual unjail exemption", "A"),
    (0x3C35A2E, JAIL, "jail_validator guard", "B"),
    (0x3C377C7, (0x3C377B0, 0x3C37AD7), "ChangeProfile protected signer guard", "B"),
    (0x4224B4E, (0x4224B30, 0x42258C8), "signer weight builder (protected rows)", "B"),
    (0x4224CA0, (0x4224B30, 0x42258C8), "signer weight builder (second pass)", "B"),
    (0x2C68DA5, (0x2C68BB0, 0x2C68E80), "TokenDelegate self-undelegation", "B"),
]


def classify(image, va, fde):
    """A: call [rip] through slot A with no inline chain-3 test in front of it.
    B: call [rip] through slot B, or `cmp r8, 3` followed (<= 0x20 bytes) by a load of 0x64fdba8."""
    rows = x86_115.decode_range(image, *fde)
    at = {r.va: r for r in rows}
    assert va in at, "%#x is not an instruction start" % va
    row = at[va]
    if row.op == "calli":
        slot = rip(row.a)
        if slot == SLOT_B:
            return "B", "call [%#x]" % slot
        assert slot == SLOT_A, "site %#x calls slot %#x" % (va, slot)
        prev = [r for r in rows if va - 0x30 <= r.va < va and 0x64FDBA8 in (rip(r.a), rip(r.b))]
        return ("B" if prev else "A"), "call [%#x]" % slot
    assert row.op == "cmp" and row.b == ("i", 3), "site %#x is %s %r %r" % (va, row.op, row.a, row.b)
    near = [r for r in rows if va < r.va <= va + 0x20 and 0x64FDBA8 in (rip(r.a), rip(r.b))]
    assert near, "no load of 0x64fdba8 after %#x" % va
    return "B", "cmp r%d,3; state 0x64fdba8 read at %#x" % (row.a[1], near[0].va)


def rip(op):
    """Absolute address of a RIP-relative memory operand (the decoder folds RIP into disp)."""
    if op and op[0] == "m" and op[1] is None and op[2] is None:
        return op[4]
    return None


def run_sites(image):
    rows = []
    for va, fde, label, want in SITES:
        assert image.exact_fde(fde[0]) == fde, "FDE %#x" % fde[0]
        assert fde[0] <= va < fde[1]
        kind, how = classify(image, va, fde)
        assert kind == want, "site %#x is %s, listed %s" % (va, kind, want)
        rows.append(("site", "%#x" % va, "fde=%#x..%#x" % fde, kind, "%s;%s" % (label, how)))
    return rows


# ---------------------------------------------------------------- driver

def run_all(image, patches=None):
    return (run_selectors(image, patches) + run_unjail(image, patches) + run_vote(image, patches)
            + run_jail_selection(image, patches))


CONTROLS = [
    # (name, va, kind): each patched build must change at least one row (or halt).
    ("B_cmp_3_to_2", 0x46F40B3, "imm"),                 # selector B: cmp dil,3 -> cmp dil,2
    ("tag2_key_byte", 0x46E8813, "xor"),                # first immediate byte of the 0x64fdb70 first key
    ("wrapper_extra_key_byte", 0x46E7FAE, "xor"),       # first byte of the 0x46e7ec0 immediate 0xfd982749
    ("A_tag1_skips_once", 0x46F3FE1, "jne_je"),         # tag 1: jne (state != 0 -> Once::call) -> je
    ("unjail_site_uses_slot_B", 0x3C3CC06, "slot_b"),   # 0x3c3cc04 call [slot A] -> call [slot B]
    ("vote_site_uses_slot_B", 0x3C3C5AD, "slot_b"),     # 0x3c3c5ab call [slot A] -> call [slot B]
]


def check_static(image):
    for va in list(REAL) + list(REAL_BODY) + [BODY[0], JAIL[0]]:
        s, _ = image.exact_fde(va)
        assert s == va, "%#x is not an FDE start" % va
    assert image.exact_fde(BODY[0]) == BODY and image.exact_fde(JAIL[0]) == JAIL
    rel = image.relative()
    for slot, target in ((SLOT_A, SEL_A), (SLOT_B, SEL_B), (SLOT_ONCE, ONCE), (VTABLE + 0x20, CALL_MUT),
                         (0x64DF6B8, PANIC)):
        assert rel.get(slot) == target, "slot %#x -> %#x" % (slot, rel.get(slot, 0))
    for static, init in STATIC.items():
        assert rel.get(static) == init, "static %#x" % static
        raw = image.blob[image.offset(static):image.offset(static) + 32]
        assert raw == bytes(24) + b"\x03" + bytes(7), "file bytes of %#x" % static
    assert image.blob[image.offset(0x7DE6A6):image.offset(0x7DE6A6) + 13] == b"invalid chain"


def resolve_controls(image):
    out = []
    for name, va, kind in CONTROLS:
        old = image.blob[image.offset(va):image.offset(va) + 4]
        if kind == "imm":
            assert old[0] == 3
            new = {va: 2}
        elif kind == "xor":
            new = {va: old[0] ^ 1}
        elif kind == "jne_je":
            assert old[0] == 0x75, old.hex()
            new = {va: 0x74}
        else:
            end = va + 4
            assert end + struct.unpack("<i", old)[0] == SLOT_A, name
            disp = struct.pack("<i", SLOT_B - end)
            new = {va + i: disp[i] for i in range(4) if disp[i] != old[i]}
        out.append((name, new))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--part")
    args = ap.parse_args()
    image = load_image(ROOT / "artifacts/node/115/hl-node", SHA256)
    check_static(image)
    if args.part:
        for r in {"sel": run_selectors, "unjail": run_unjail, "vote": run_vote,
                  "jail": run_jail_selection}[args.part](image):
            print("\t".join(r))
        return
    rows = run_sites(image) + run_all(image)
    text = "\n".join([HEADER] + ["\t".join(r) for r in rows]) + "\n"
    if args.write:
        VECTORS.write_text(text)
    elif VECTORS.read_text() != text:
        raise SystemExit("FAIL: vectors.tsv differs from the #115 emulation")
    base = text.splitlines()
    for name, patch in resolve_controls(image):
        where = ",".join("%#x=%02x" % kv for kv in sorted(patch.items()))
        try:
            alt = "\n".join([HEADER] + ["\t".join(r) for r in run_sites(image) + run_all(image, patch)])
            diff = [b.split("\t")[:2] + b.split("\t")[3:5] for a, b in zip(base, alt.splitlines()) if a != b]
        except (Halt, AssertionError, Panic) as error:
            print("control %-24s %s: halts (%s)" % (name, where, str(error)[:70]))
            continue
        if not diff:
            raise SystemExit("FAIL: control %s left every row unchanged" % name)
        print("control %-24s %s: %d rows changed, first %s" % (name, where, len(diff), "/".join(diff[0])[:90]))
    missing = sorted(hex(va) for va in list(REAL) + list(REAL_BODY) + [BODY[0], JAIL[0]] if va not in SEEN)
    assert not missing, "listed as run on target bytes but never entered: %s" % missing
    for lo, hi in (image.exact_fde(SEL_A), image.exact_fde(SEL_B), image.exact_fde(0x46E7EC0)):
        body = [row.va for row in x86_115.decode_range(image, lo, hi)]
        print("%#x..%#x instructions executed %d of %d" % (lo, hi, sum(va in SEEN for va in body), len(body)))
    print("callees entered on target bytes %d" % len(set(REAL) | set(REAL_BODY)))
    counts = {}
    for r in rows:
        counts[r[0]] = counts.get(r[0], 0) + 1
    print("target %s" % SHA256)
    print("rows %d %s" % (len(rows), counts))
    print("controls detected %d/%d" % (len(CONTROLS), len(CONTROLS)))
    print("vectors.tsv %s" % ("written" if args.write else "matches"))


if __name__ == "__main__":
    main()
