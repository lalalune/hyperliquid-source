#!/usr/bin/env python3
"""RE-011 #3918: run the nonce record and the pool hand-off of the three node #115 HyperEVM block builders in the
offline x86-64 interpreter.

The binary is never executed: tools/x86_115.py interprets its instruction bytes. Each case is one stitched run
of a builder with three phases (addresses in README.md):

    T  entry .. the transaction loop's iterator call   every call stubbed (returns 0); real prologue and pool take
    I  per transaction: the tx-type jump .. the return of the L1Map insert (0x2dc89a0 / 0x4ddab60), all real code
    X  loop exit .. the indirect call through GOT 0x64e6e68 (pool prune 0x42114e0)   every call stubbed

State base S (the builder's second argument) holds two marked 0x28-byte pools. T shows which pool the builder
empties for its block; I shows which transaction field and which 20-byte slot feed the map; X shows which pool
and which map reach the prune call. Real code in I: the insert and everything it reaches (sorted-ring search
0x24ca200 / insert 0x24bd500, ring -> B-tree 0x23a1bd0, B-tree insert 0x26d5f20, ...). Stubbed: jemalloc
allocate / reallocate / free and libc memcpy/memmove/memset/memcmp.

    python3 -B emulate.py            # interpret every case and compare with cases.tsv
    python3 -B emulate.py --write    # regenerate cases.tsv
"""
import argparse
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402
from x86_115 import (RAX, RDI, RDX, RSI, RCX, R8, RSP, R14, R15, HEAP_BASE, STACK_TOP, Halt,  # noqa: E402
                     Machine, load_image)

NICHE = 0x8000000000000000
MAX = 0xFFFFFFFFFFFFFFFF
ENTRY_RSP = STACK_TOP - 0x100
PRUNE_SLOT = 0x64E6E68
POOL_NONCE_TABLE = 0x7BD9C0     # RE-001-node115-evm-pool-prune: nonce offset per tx type in a 352-byte pool row
SLOTS = (0x68, 0x70, 0x78, 0x88)  # every tx-relative qword a nonce-select arm reads (static_checks pins them)

# Per builder: loop-call stop of T, insert slice of I, slice of X, frame offsets, pool offsets in S.
BUILDERS = {
    0x29A6B90: dict(loop=0x29A6F18, sel=0x29A80A1, ret=0x29A812C, exit=0x29A86DE, prune=0x29A89D8,
                    tx=0x9E0, key=0xD0, map=0x860, regs={}, pools=(0x2240, 0x25F0)),
    0x5601E50: dict(loop=0x56022D3, sel=0x5603435, ret=0x56034B8, exit=0x5603A77, prune=0x5603D95,
                    tx=0x900, key=0x70, map=0x230, regs={R15: 0x370}, pools=(0x3EB8, 0x4268)),
    0x5605EE0: dict(loop=0x560636A, sel=0x5607436, ret=0x56074C4, exit=0x5607A7E, prune=0x5607D74,
                    tx=0x8E0, key=0x80, map=0x220, regs={R14: 0x360}, pools=(0x3348, 0x36F8)),
}
IMPORTS = {0x64DF508: "memcpy", 0x64DF750: "memset", 0x64DFB50: "memcmp", 0x64DF568: "memmove"}
MARK = 0x7700000000
ARENA = HEAP_BASE + 0x1000
STATE_SIZE = 0x5000


def u64(v):
    return struct.pack("<Q", v & MAX)


class Run(Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.next_alloc = ARENA
        self.sizes = {}
        self.stubbed = []
        relative = image.relative()
        self.memory.statics.update(relative)
        bss = image.named[".bss"]
        low, high = bss["address"], bss["address"] + bss["size"]
        plain = self.memory.bytes_at

        def bytes_at(addr, count):
            if low <= addr < high and addr not in self.memory.statics:
                return bytes(count)
            return plain(addr, count)
        self.memory.bytes_at = bytes_at
        for i, slot in enumerate(IMPORTS):
            self.memory.statics[slot] = MARK + 0x10 * i
        mem = self.memory

        def alloc(m):
            m.regs[RAX] = self.bump(m.regs[RDI])

        def realloc(m):
            old, size = m.regs[RDI], m.regs[RSI]
            new = self.bump(size)
            mem.copy(new, old, min(size, self.sizes.get(old, 0)))
            m.regs[RAX] = new

        def dealloc(m):
            pass

        def memcpy(m):
            mem.copy(m.regs[RDI], m.regs[RSI], m.regs[RDX])
            m.regs[RAX] = m.regs[RDI]

        def memset(m):
            mem.put_bytes(m.regs[RDI], bytes([m.regs[RSI] & 0xFF]) * m.regs[RDX])
            m.regs[RAX] = m.regs[RDI]

        def memcmp(m):
            a = mem.bytes_at(m.regs[RDI], m.regs[RDX])
            b = mem.bytes_at(m.regs[RSI], m.regs[RDX])
            m.regs[RAX] = 0 if a == b else (1 if a > b else 0xFFFFFFFF)

        hooks = {relative[0x64DF480]: alloc, relative[0x64DF4A0]: dealloc, 0x635A7A0: realloc}
        for i, name in enumerate(IMPORTS.values()):
            hooks[MARK + 0x10 * i] = {"memcpy": memcpy, "memset": memset, "memcmp": memcmp, "memmove": memcpy}[name]
        self.slots = hooks
        self.calls = {0x635A7A0: realloc}
        text = image.named[".text"]
        starts = frozenset(s for s in image.starts if text["address"] <= s < text["address"] + text["size"])
        self.all_real = starts - set(hooks) - set(self.calls)
        self.step_limit = 3_000_000

    def bump(self, size, align=16):
        at = (self.next_alloc + align - 1) & ~(align - 1)
        self.next_alloc = at + max(size, 1)
        self.sizes[at] = size
        if self.next_alloc >= HEAP_BASE + X.HEAP_SIZE:
            raise Halt("arena exhausted")
        return at

    def run(self, start, stop, *, stub_all, same_depth=True):
        """Interpret from `start` until pc == `stop` (at the starting stack depth unless same_depth is False);
        stop is not executed."""
        self.real = frozenset() if stub_all else self.all_real
        pc, limit, depth0 = start, self.step_limit, self.regs[RSP]
        while not (pc == stop and (self.regs[RSP] == depth0 or not same_depth)):
            limit -= 1
            if limit < 0:
                raise Halt("step limit at %#x" % pc)
            row = self.cache.get(pc)
            if row is None:
                row = X.decode(self.read_code, pc)
                self.cache[pc] = row
            self.steps += 1
            if stub_all and row.op in ("call", "calli"):
                target = row.target if row.op == "call" else self.get(row.a, 8)
                hook = self.slots.get(target) if row.op == "calli" else self.calls.get(target)
                if hook in (self.slots.get(MARK), self.slots.get(MARK + 0x30)):   # memcpy / memmove stay real
                    self.push(row.next)
                    self.stub(hook)
                    pc = self.pop()
                    continue
                self.stubbed.append(target)
                self.regs[RAX] = 0
                self.regs[RDX] = 0
                pc = row.next
                continue
            pc = self.step(row)
            if not (X.STACK_TOP - X.STACK_SIZE <= self.regs[RSP] <= ENTRY_RSP):
                raise Halt("stack left the frame at %#x" % pc)


def read_map(mem, at):
    """Decode an L1Map<[u8; 20], u64> (ring of 32-byte rows or B-tree) into (form, [(key, value)...])."""
    w0, w1, w2, w3 = struct.unpack("<4Q", mem.bytes_at(at, 32))
    if w0 != NICHE:
        cap, ptr, head, n = w0, w1, w2, w3
        rows = []
        for i in range(n):
            phys = (head + i) % cap
            r = mem.bytes_at(ptr + 32 * phys, 32)
            rows.append((r[:20], struct.unpack_from("<Q", r, 0x18)[0]))
        return "ring", rows

    def walk(node, height):
        out = []
        n = struct.unpack("<H", mem.bytes_at(node + 0x13E, 2))[0]
        for i in range(n + 1):
            if height:
                out += walk(struct.unpack("<Q", mem.bytes_at(node + 0x140 + 8 * i, 8))[0], height - 1)
            if i < n:
                out.append((mem.bytes_at(node + 0x60 + 20 * i, 20),
                            struct.unpack("<Q", mem.bytes_at(node + 8 + 8 * i, 8))[0]))
        return out
    rows = walk(w1, w2) if w1 else []
    if len(rows) != w3:
        raise Halt("tree length %d != %d" % (len(rows), w3))
    return "tree", rows


def pool_marker(base, which):
    return b"".join(u64(0x5100000000000000 | which << 32 | base << 8 | i) for i in range(5))


def run_block(image, builder, txs, flag, patches=None, probe=False):
    """txs: (sender byte, tx type, nonce). Returns the observations of one stitched run."""
    b = BUILDERS[builder]
    m = Run(image, patches)
    mem = m.memory
    mem.reset()
    state = m.bump(STATE_SIZE)
    for i, off in enumerate(b["pools"]):
        mem.put_bytes(state + off, pool_marker(i, 1))
    out_slot, arg3, arg4 = m.bump(0x400), m.bump(0x200), m.bump(0x200)
    m.regs = [0] * 16
    m.regs[RSP] = ENTRY_RSP
    m.push(0xDEAD0000)
    m.regs[RDI], m.regs[RSI], m.regs[RDX], m.regs[RCX], m.regs[R8] = out_slot, state, flag, arg3, arg4
    # T
    m.run(builder, b["loop"], stub_all=True, same_depth=False)
    frame = m.regs[RSP]
    pools_after = [mem.bytes_at(state + off, 0x28) for off in b["pools"]]
    taken = [i for i, p in enumerate(pools_after) if p != pool_marker(i, 1)]
    if len(taken) != 1 or pools_after[taken[0]] != u64(0) + u64(8) + u64(0) + u64(0) + u64(0):
        raise Halt("pool take not observed: %r" % taken)
    queue_input = [i for i in range(2) if mem.bytes_at(frame + 0x10, 0x28) == pool_marker(i, 1)]
    # I
    inserted = []
    for sender, ttype, nonce in txs:
        mem.put_bytes(frame + b["tx"], u64(ttype))
        for off in SLOTS:
            mem.put_bytes(frame + b["tx"] + off, u64((off << 40 | nonce) if probe else nonce))
        mem.put_bytes(frame + b["key"], bytes([sender]) * 20)
        for reg, off in b["regs"].items():
            m.regs[reg] = frame + off
        m.regs[RSP] = frame
        m.run(b["sel"], b["ret"], stub_all=False)
        if m.regs[RSP] != frame:
            raise Halt("unbalanced insert slice")
    form, rows = read_map(mem, frame + b["map"])
    map_words = mem.bytes_at(frame + b["map"], 32)
    # X
    m.regs[RSP] = frame
    m.run(b["exit"], b["prune"], stub_all=True)
    target = m.get(X.decode(m.read_code, b["prune"]).a, 8)
    if m.image.relative().get(PRUNE_SLOT) != target and target != m.memory.statics.get(PRUNE_SLOT):
        raise Halt("prune slot target %#x" % target)
    pruned = [i for i, off in enumerate(b["pools"]) if m.regs[RDI] == state + off]
    handed = mem.bytes_at(m.regs[RSI], 32) == map_words
    return dict(taken=taken[0], queue=queue_input, pruned=pruned, handed=handed, form=form, rows=rows)


# ---- cases --------------------------------------------------------------------------------------------------

def cases():
    out = [
        ("empty-block", []),
        ("one-tx", [(0xA1, 2, 7)]),
        ("same-sender-later-lower", [(0xA1, 2, 9), (0xA1, 0, 3)]),
        ("same-sender-rising", [(0xB2, 2, 0), (0xB2, 2, 1), (0xB2, 4, 2)]),
        ("unsorted-senders", [(0xC3, 2, 5), (0x11, 0, 1), (0x80, 1, 2), (0x11, 2, 4), (0xFF, 3, 9)]),
        ("ring-wraps", [(0xF0 - i, 2, i) for i in range(12)]),
        ("nonce-extremes", [(0x01, 2, 0), (0x02, 0, MAX), (0x01, 1, MAX - 1)]),
        ("tx-types", [(0x10 + t, t, 100 + t) for t in range(5)]),
        ("sixty-four", [((i * 37 + 5) & 0xFF, 2, i) for i in range(64)]),
        ("sixty-four-then-repeat", [((i * 37 + 5) & 0xFF, 2, i) for i in range(64)] + [(5, 2, 999)]),
        ("promote-to-tree", [((i * 37 + 5) & 0xFF, 2, i) for i in range(65)]),
        ("tree-updates", [((i * 37 + 5) & 0xFF, i % 5, i) for i in range(120)]
         + [((i * 37 + 5) & 0xFF, 2, 1000 + i) for i in (0, 17, 63, 64, 119)]),
    ]
    return out


COLUMNS = ("builder", "flag", "case", "taken", "queue", "pruned", "handed", "form", "map", "txs")


def encode_txs(txs):
    return ";".join("%02x:%d:%d" % t for t in txs) or "-"


def row(builder, flag, name, r, txs):
    return [hex(builder), str(flag), name, str(r["taken"]), ",".join(map(str, r["queue"])) or "-",
            ",".join(map(str, r["pruned"])) or "-", str(int(r["handed"])), r["form"],
            " ".join("%02x=%d" % (k[0], v) for k, v in r["rows"]) or "-", encode_txs(txs)]


def type_probe(image, builder, patches=None):
    """Which tx-relative offset each tx type's nonce comes from (sentinel offsets in every candidate slot)."""
    r = run_block(image, builder, [(0x10 + t, t, 1) for t in range(5)], 0, patches, probe=True)
    return [v >> 40 for _, v in r["rows"]]


MUTATIONS = [
    # (address, new byte, description). Each must change a case row or the type probe of the first builder.
    (0x29A6CBA, 0x44, "0x29a6cb8 cmovne -> cmove: the other pool is taken for the block"),
    (0x29A89C9, 0x44, "0x29a89c7 cmovne -> cmove: the taken pool is pruned"),
    (0x29A80D5, 0x60, "0x29a80d1 [rsp+0xa58] -> [rsp+0xa60]: types 2 and 4 read another field"),
    (0x2DC8B35, 0x92, "0x2dc8b33 setae -> setb: the ring is promoted below 64 rows"),
    (0x2DC8C78, 0x14, "0x2dc8c76 mov [r12], rax -> mov [r12], rdx: an existing sender keeps its old nonce"),
]


def static_checks(image):
    """Re-derive the static observations README.md cites; returns a list of failures."""
    bad = []

    def at(va, n):
        return image.blob[image.offset(va):image.offset(va) + n]

    def rel32(va):
        return va + 5 + struct.unpack("<i", at(va + 1, 4))[0]

    for start, end in ((0x29A6B90, 0x29A9E57), (0x5601E50, 0x5605ED6), (0x5605EE0, 0x5609DE8),
                       (0x2DC89A0, 0x2DC8E84), (0x42114E0, 0x42119CD)):
        if tuple(image.fde(start)) != (start, end):
            bad.append("fde %#x" % start)
    relative = image.relative()
    if relative.get(PRUNE_SLOT) != 0x42114E0 or relative.get(0x64E6E38) != 0x433E7A0:
        bad.append("got slots")
    for va, target in ((0x29A8127, 0x2DC89A0), (0x56034B3, 0x4DDAB60), (0x56074BF, 0x4DDAB60)):
        if at(va, 1) != b"\xe8" or rel32(va) != target:
            bad.append("insert call %#x" % va)
    for va in (0x29A89D8, 0x5603D95, 0x5607D74):
        if at(va, 2) != b"\xff\x15" or va + 6 + struct.unpack("<i", at(va + 2, 4))[0] != PRUNE_SLOT:
            bad.append("prune call %#x" % va)
    # revm call and Err arm of 0x29a6b90: the Err result drops and jumps back to the loop head 0x29a6f08,
    # never reaching the nonce select at 0x29a80a1 (RE-011-i3918-builder-receipt-row cites the same bytes).
    if at(0x29A7BB8, 14) != bytes.fromhex("83bc24e0020000010f85e8000000") or rel32(0x29A7C10) != 0x29A6F08:
        bad.append("err arm")
    # Nonce select arms: each loads one tx-relative qword into rdx; the four displacements are SLOTS.
    arms = {0x29A6B90: (0x9E0, (0x29A80D1, 0x29A80DB, 0x29A80E5, 0x29A80EF)),
            0x5601E50: (0x900, (0x5603465, 0x560346F, 0x5603479, 0x5603483)),
            0x5605EE0: (0x8E0, (0x560746E, 0x5607478, 0x5607482, 0x560748C))}
    for builder, (tx, vas) in arms.items():
        disps = sorted(struct.unpack("<i", at(va + 4, 4))[0] - tx for va in vas
                       if at(va, 4) == bytes.fromhex("488b9424"))
        if tuple(disps) != SLOTS:
            bad.append("nonce arms %#x %r" % (builder, disps))
    return bad


def pool_table(image):
    o = image.offset(POOL_NONCE_TABLE)
    return list(struct.unpack("<5Q", image.blob[o:o + 40]))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    image = load_image()
    bad = static_checks(image)
    print("static checks: %s" % ("ok" if not bad else "FAILED " + ", ".join(bad)))
    table = pool_table(image)
    expect = [v - 0x10 for v in table]
    probes = {}
    for builder in BUILDERS:
        probes[builder] = type_probe(image, builder)
        print("type probe %#x: %s (pool table %s minus 0x10: %s)" % (builder, [hex(v) for v in probes[builder]],
                                                                    [hex(v) for v in table], [hex(v) for v in expect]))
    rows, halts = [], 0
    for builder in BUILDERS:
        for flag in (0, 1):
            for name, txs in cases():
                try:
                    r = run_block(image, builder, txs, flag)
                except (Halt, X.EvidenceError) as exc:
                    halts += 1
                    print("HALT %#x %d %s: %s" % (builder, flag, name, exc))
                    continue
                rows.append(row(builder, flag, name, r, txs))
    text = "\t".join(COLUMNS) + "\n" + "".join("\t".join(r) + "\n" for r in rows)
    by_case = {}
    for r in rows:
        by_case.setdefault((r[1], r[2]), set()).add(tuple(r[3:]))
    differing = sorted(k for k, v in by_case.items() if len(v) != 1)
    first = list(BUILDERS)[0]
    detected = 0
    for addr, byte, why in MUTATIONS:
        changed = False
        for flag in (0, 1):
            for name, txs in cases():
                if changed:
                    break
                base = [r for r in rows if r[0] == hex(first) and r[1] == str(flag) and r[2] == name]
                try:
                    mrow = row(first, flag, name, run_block(image, first, txs, flag, {addr: byte}), txs)
                except (Halt, X.EvidenceError):
                    mrow = None
                changed = not base or mrow != base[0]
        if not changed:
            changed = type_probe(image, first, {addr: byte}) != probes[first]
        detected += changed
        print("mutation %s: %s" % ("detected" if changed else "MISSED", why))
    model_bad = []
    for r in rows:
        txs = [] if r[9] == "-" else [tuple(int(x, 16) if i == 0 else int(x) for i, x in enumerate(t.split(":")))
                                      for t in r[9].split(";")]
        last = {}
        for sender, _, nonce in txs:
            last[sender] = nonce
        want = " ".join("%02x=%d" % (k, last[k]) for k in sorted(last)) or "-"
        if want != r[8]:
            model_bad.append((r[0], r[1], r[2]))
    flags_ok = all(r[3] == r[1] and r[4] == r[1] and r[5] == str(1 - int(r[1])) and r[6] == "1" for r in rows)
    probes_ok = all(p == expect for p in probes.values())
    print("rows %d, halts %d, builders disagreeing on %d cases %s, last-write model differs on %d rows, "
          "take/prune/hand-off as stated: %s, probes match the pool table: %s, mutations detected %d/%d"
          % (len(rows), halts, len(differing), differing, len(model_bad), flags_ok, probes_ok, detected,
             len(MUTATIONS)))
    path = HERE / "cases.tsv"
    if args.write:
        path.write_text(text)
        print("wrote", path)
    elif not path.exists() or path.read_text() != text:
        print("cases.tsv differs from a fresh interpretation")
        return 1
    ok = (not bad and halts == 0 and not differing and not model_bad and flags_ok and probes_ok
          and detected == len(MUTATIONS))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
