#!/usr/bin/env python3
"""RE-012 #3911: replay the #115 peer-response conversion 0x4fae2f0 (slot 0x64ebb80), the step the validator
RPC exchange 0x59f73d0 runs on a decoded response before it reports `Peer response`.

The pinned node #115 bytes are interpreted offline by tools/x86_115.py; the binary is never executed.
Run as #115 code: the conversion 0x4fae2f0, the pair collector 0x5acc6d0 and its IntoIter<Arc> drop 0x59d1000,
RawVec::grow_one 0x59635e0 with finish_grow 0x5963650, the output element drop 0x5b4db60 with its pair-vector
drop 0x5b0dd90, and the Keccak sponge 0x5cda910 (absorb), 0x5cdad40 (pad and squeeze) and 0x5cda380
(keccak-f, behind slot 0x64ecb70).
Scripted boundaries, inputs recorded:
- 0x57e8d40, the payload hash (it allocates the 29-byte label `Hyperliquid Consensus Payload` and serializes
  through 0x5823db0): returns the hash the case assigns to that payload's bytes, a function of the bytes;
- the drops 0x5b50990 (input elements), 0x4f34080 and 0x5b1fc50 (payload fields after +0x18), 0x59ce170
  (input IntoIter) and Arc::drop_slow 0x5a8e7c0 (slot 0x64e4cb8);
- the allocator (0x6355830, 0x635a7a0, 0x635a790, 0x63577f0, 0x635de30) and memcpy.

    python3 verify.py               # replay, compare with vectors.tsv and records.json
    python3 verify.py --self-test   # also require every byte-patch control to change the observations
    python3 verify.py --write       # rewrite the retained copies
"""

import hashlib
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as X  # noqa: E402

CONVERT = 0x4FAE2F0
PAYLOAD_HASH = 0x57E8D40
LABEL = (0x936313, b"Hyperliquid Consensus Payload")
REAL = {CONVERT, 0x5ACC6D0, 0x59D1000, 0x59635E0, 0x5963650, 0x5CDA910, 0x5CDAD40, 0x5CDA380,
        0x5B4DB60, 0x5B0DD90}
SLOT_TARGETS = {
    0x64EBB80: CONVERT,     # the exchange's conversion slot
    0x64EBB88: 0x59635E0,   # RawVec<0x1b0-byte element>::grow_one
    0x64E0148: 0x5CDA910,   # Keccak absorb
    0x64E0150: 0x5CDAD40,   # Keccak pad and squeeze
    0x64ECB70: 0x5CDA380,   # keccak-f
    0x64E4CB8: 0x5A8E7C0,   # Arc::drop_slow
    0x64DF480: 0x6355830,   # allocation (size)
    0x64DF588: 0x635A7A0,   # reallocation (ptr, new size)
    0x64DF580: 0x635A790,   # aligned reallocation
    0x64DF590: 0x63577F0,   # aligned allocation
    0x64DF4A0: 0x635DE30,   # sized free
}
DROPS = {0x5B50990: "drop_input_elements", 0x4F34080: "drop_payload_tail", 0x59CE170: "drop_input_iter",
         0x5B1FC50: "drop_output_payload_tail"}
PANICS = {0x16817E0, 0x1680E60, 0x1681E40, 0x141E264, 0x1680CAB}
GLOB_SLOTS = {0x64DF508: "memcpy"}

ITEM = 0x190            # input element
PAYLOAD = 0x178         # the hashed part of an input element
ELEMENT = 0x1B0         # output element
NICHE = 0x8000000000000000
VARIANT = NICHE + 1
OUT = X.HEAP_BASE + 0x100
REQUEST = X.HEAP_BASE + 0x200
INPUT = X.HEAP_BASE + 0x300
BUMP = X.HEAP_BASE + 0x1000
# payload offsets read by the conversion
TX_HASHES = 0x00        # Vec<[u8; 32]>: cap, ptr, len
TAG_A = 0x18            # VARIANT here selects round +0x50 and link +0x68
TAG_B = 0xA8            # VARIANT here (and not at TAG_A) selects link +0x60
ROUND_A, ROUND = 0x50, 0xA0
LINK_A, LINK_B, LINK = 0x68, 0x60, 0xF0
TXS = 0x178             # Vec<Arc<_>>: cap, ptr, len; Arc data +0x10 is (cap, ptr, len) of the bytes


def _strict_object_pairs_224_0234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def keccak256(data):
    """Keccak-256 with the original 0x01 padding (independent reference)."""
    rc = []
    r = 1
    for _ in range(24):
        c = 0
        for j in range(7):
            r = ((r << 1) ^ ((r >> 7) * 0x71)) % 256
            if r & 2:
                c |= 1 << ((1 << j) - 1)
        rc.append(c)
    rot = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
    m64 = (1 << 64) - 1

    def f(a):
        for rnd in range(24):
            c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
            d = [c[(x - 1) % 5] ^ ((c[(x + 1) % 5] << 1 | c[(x + 1) % 5] >> 63) & m64) for x in range(5)]
            a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
            b = [[0] * 5 for _ in range(5)]
            for x in range(5):
                for y in range(5):
                    n = rot[x][y]
                    b[y][(2 * x + 3 * y) % 5] = ((a[x][y] << n) | (a[x][y] >> (64 - n))) & m64 if n else a[x][y]
            a = [[b[x][y] ^ (~b[(x + 1) % 5][y] & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
            a[0][0] ^= rc[rnd]
        return a

    rate = 136
    msg = bytearray(data) + b"\x01" + bytes((-len(data) - 1) % rate)
    msg[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for at in range(0, len(msg), rate):
        for i in range(rate // 8):
            a[i % 5][i // 5] ^= int.from_bytes(msg[at + 8 * i:at + 8 * i + 8], "little")
        a = f(a)
    return b"".join(a[i % 5][i // 5].to_bytes(8, "little") for i in range(4))


if keccak256(b"").hex() != "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470":
    raise SystemExit("reference keccak256 is wrong")


def h(n):
    return bytes([n]) * 32


def block(hash_n, link_n=0, round_=0, variant="d", txs=(), hashes=None, strong=2):
    return {"hash": hash_n, "link": link_n, "round": round_, "variant": variant, "txs": list(txs),
            "hashes": hashes, "strong": strong}


def chain(n, round_=10, variant="d"):
    return [block(1 + i % 250, 1 + (i + 1) % 250, round_, variant) for i in range(n)]


NONE_ITEM = None
CASES = [
    ("empty", [], 1, 0),
    ("one", [block(1, 2)], 1, 0),
    ("one_wrong_hash", [block(2, 3)], 1, 0),
    ("chain2", [block(1, 2), block(2, 3, 5)], 1, 5),
    ("chain2_variant_a", [block(1, 2, variant="a"), block(2, 3, 5, variant="a")], 1, 5),
    ("chain2_variant_b", [block(1, 2, variant="b"), block(2, 3, 5, variant="b")], 1, 5),
    ("chain2_broken", [block(1, 2), block(9, 3, 5)], 1, 5),
    ("chain3_broken_last", [block(1, 2), block(2, 3, 5), block(7, 4, 5)], 1, 5),
    ("round_equal_floor", [block(1, 2, 0), block(2, 3, 5)], 1, 5),
    ("round_below_floor", [block(1, 2, 0), block(2, 3, 4)], 1, 5),
    ("round_first_unchecked", [block(1, 2, 0)], 1, 100),
    ("round_max_saturates", [block(1, 2), block(2, 3, 2**64 - 1)], 1, 2**64 - 1),
    ("round_max_below_max", [block(1, 2), block(2, 3, 2**64 - 1)], 1, 2**64 - 2),
    ("variant_a_round_field", [block(1, 2, variant="a"), block(2, 3, ("a", 4, 9), variant="a")], 1, 5),
    ("variant_a_round_field_ok", [block(1, 2, variant="a"), block(2, 3, ("a", 5, 0), variant="a")], 1, 5),
    ("txs_ok", [block(1, 2, txs=[b"tx-one", b"tx-two-" * 30])], 1, 0),
    ("txs_empty_bytes", [block(1, 2, txs=[b""])], 1, 0),
    ("txs_wrong_second", [block(1, 2, txs=[b"a", b"b"], hashes=[b"a", b"c"])], 1, 0),
    ("txs_more_hashes", [block(1, 2, txs=[b"a"], hashes=[b"a", b"b"])], 1, 0),
    ("txs_more_txs", [block(1, 2, txs=[b"a", b"b"], hashes=[b"a"])], 1, 0),
    ("txs_last_ref", [block(1, 2, txs=[b"a", b"b"], hashes=[b"a", b"c"], strong=1)], 1, 0),
    ("chain_txs_second_bad", [block(1, 2, txs=[b"x"]), block(2, 3, 5, txs=[b"y"], hashes=[b"z"])], 1, 5),
    ("none_first", [NONE_ITEM, block(1, 2)], 1, 0),
    ("none_second", [block(1, 2), NONE_ITEM, block(2, 3, 5)], 1, 5),
    ("len_300", chain(300), 1, 10),
    ("len_301", chain(301), 1, 10),
]


class Run:
    def __init__(self, image, patches=None):
        self.image = image
        self.m = X.Machine(image, patches)
        self.cursor = BUMP
        self.sizes = {}
        self.allocs, self.frees, self.drops, self.hashed, self.drop_slow = [], [], [], [], []
        m = self.m
        rel = image.relative()
        got = image.named[".got"]
        for slot, target in rel.items():
            if got["address"] <= slot < got["address"] + got["size"]:
                m.memory.statics[slot] = target
        for slot, target in SLOT_TARGETS.items():
            if rel.get(slot) != target:
                raise X.EvidenceError("slot %#x resolves to %#x" % (slot, rel.get(slot, 0)))
        names = dict(self.glob_names())
        for slot, name in GLOB_SLOTS.items():
            if names.get(slot) != name:
                raise X.EvidenceError("slot %#x is %r" % (slot, names.get(slot)))
            m.memory.statics[slot] = 0xF0000000 + slot
        at = image.offset(LABEL[0])
        if image.blob[at:at + len(LABEL[1])] != LABEL[1]:
            raise X.EvidenceError("payload hash label moved")
        m.real = frozenset(REAL)
        m.calls = {PAYLOAD_HASH: self.payload_hash}
        for va, name in DROPS.items():
            m.calls[va] = self.dropper(name)
        m.slots = {0x6355830: self.malloc, 0x635A7A0: self.realloc, 0x635A790: self.realloc,
                   0x63577F0: self.malloc_aligned, 0x635DE30: self.free, 0x5A8E7C0: self.arc_drop_slow,
                   0xF0000000 + 0x64DF508: self.memcpy}
        for va in PANICS:
            m.slots[va] = self.unexpected("panic %#x" % va)

    def glob_names(self):
        image = self.image
        dyn, dstr = image.named[".dynsym"], image.named[".dynstr"]
        for slot, kind, _, sym in image.relocations():
            if kind in (1, 6):
                name_at = struct.unpack_from("<I", image.blob, dyn["offset"] + 24 * sym)[0] + dstr["offset"]
                yield slot, image.blob[name_at:image.blob.index(b"\0", name_at)].decode()

    # --- scripted boundaries -------------------------------------------------
    def alloc(self, n):
        addr = self.cursor
        self.cursor = (addr + max(n, 16) + 15) & ~15
        if self.cursor > X.HEAP_BASE + X.HEAP_SIZE:
            raise X.Halt("interpreter heap exhausted")
        self.m.memory.put_bytes(addr, bytes(n))
        self.sizes[addr] = n
        return addr

    def unexpected(self, what):
        def hook(m):
            raise X.Halt("unexpected call: " + what)
        return hook

    def malloc(self, m):
        self.allocs.append(m.regs[X.RDI])
        m.regs[X.RAX] = self.alloc(m.regs[X.RDI])

    def malloc_aligned(self, m):
        raise X.Halt("unexpected aligned allocation")

    def realloc(self, m):
        ptr, size = m.regs[X.RDI], m.regs[X.RSI]
        self.allocs.append(size)
        new = self.alloc(size)
        m.memory.put_bytes(new, m.memory.bytes_at(ptr, min(size, self.sizes.get(ptr, 0))))
        m.regs[X.RAX] = new

    def free(self, m):
        self.frees.append([self.label(m.regs[X.RDI]), m.regs[X.RSI]])

    def memcpy(self, m):
        dst, src, n = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
        if n:
            m.memory.put_bytes(dst, m.memory.bytes_at(src, n))
        m.regs[X.RAX] = dst

    def arc_drop_slow(self, m):
        self.drop_slow.append(self.label(m.memory.read(m.regs[X.RDI], 8)))

    def dropper(self, name):
        def hook(m):
            p = m.regs[X.RDI]
            mem = m.memory
            if name == "drop_input_iter":
                buf, cur, cap, end = (mem.read(p + 8 * i, 8) for i in range(4))
                detail = {"buf": self.label(buf), "cap": cap, "remaining": (end - cur) // ITEM,
                          "next": (cur - buf) // ITEM if cap else 0}
            elif name in ("drop_payload_tail", "drop_output_payload_tail"):
                detail = {"at": self.label(p)}
            else:
                detail = {"cap": mem.read(p, 8), "len": mem.read(p + 16, 8)}
            self.drops.append([name, detail])
        return hook

    def payload_hash(self, m):
        mem = m.memory
        arg = m.regs[X.RSI]
        tag, ptr = mem.read(arg, 8), mem.read(arg + 8, 8)
        key = mem.bytes_at(ptr, PAYLOAD)
        if key not in self.hash_of:
            raise X.Halt("payload not in the case")
        index, digest = self.hash_of[key]
        self.hashed.append([tag, index])
        mem.put_bytes(m.regs[X.RDI], digest)

    def label(self, addr):
        for name, (lo, hi) in self.regions.items():
            if lo <= addr < hi:
                return "%s+%#x" % (name, addr - lo) if addr != lo else name
        if X.STACK_TOP - X.STACK_SIZE <= addr < X.STACK_TOP:
            return "stack"
        return "heap+%#x" % (addr - X.HEAP_BASE)

    # --- driver --------------------------------------------------------------
    def build(self, items, want, floor):
        mem = self.m.memory
        mem.put_bytes(X.HEAP_BASE, bytes(BUMP - X.HEAP_BASE))
        self.regions = {}
        self.hash_of = {}
        self.arcs = []
        buf = self.alloc(ITEM * len(items)) if items else 8
        self.regions["input"] = (buf, buf + ITEM * len(items))
        for i, b in enumerate(items):
            at = buf + ITEM * i
            if b is None:
                mem.write(at, 8, NICHE)
                continue
            p = bytearray(PAYLOAD)
            p[0x20:0x28] = struct.pack("<Q", i + 1)   # payload marker; keeps the payloads distinct
            if b["variant"] == "a":
                p[TAG_A:TAG_A + 8] = struct.pack("<Q", VARIANT)
                p[LINK_A:LINK_A + 32] = h(b["link"])
            elif b["variant"] == "b":
                p[TAG_B:TAG_B + 8] = struct.pack("<Q", VARIANT)
                p[LINK_B:LINK_B + 32] = h(b["link"])
            else:
                p[LINK:LINK + 32] = h(b["link"])
            r = b["round"]
            if isinstance(r, tuple):        # ("a", value at +0x50, value at +0xa0)
                p[ROUND_A:ROUND_A + 8] = struct.pack("<Q", r[1])
                p[ROUND:ROUND + 8] = struct.pack("<Q", r[2])
            else:
                at_r = ROUND_A if b["variant"] == "a" else ROUND
                p[at_r:at_r + 8] = struct.pack("<Q", r)
            hashes = [keccak256(t) for t in (b["hashes"] if b["hashes"] is not None else b["txs"])]
            hb = self.alloc(32 * len(hashes)) if hashes else 1
            self.regions["hashes%d" % i] = (hb, hb + 32 * len(hashes))
            for k, d in enumerate(hashes):
                mem.put_bytes(hb + 32 * k, d)
            p[0:24] = struct.pack("<QQQ", len(hashes), hb, len(hashes))
            arcs = []
            for k, t in enumerate(b["txs"]):
                a = self.alloc(0x28)
                data = self.alloc(len(t)) if t else 1
                if t:
                    mem.put_bytes(data, t)
                mem.put_bytes(a, struct.pack("<QQQQQ", b["strong"], 1, len(t), data, len(t)))
                self.regions["arc%d.%d" % (i, k)] = (a, a + 0x28)
                arcs.append(a)
            tb = self.alloc(8 * len(arcs)) if arcs else 8
            if arcs:
                self.regions["txs%d" % i] = (tb, tb + 8 * len(arcs))
            for k, a in enumerate(arcs):
                mem.write(tb + 8 * k, 8, a)
            self.arcs += [(i, k, a) for k, a in enumerate(arcs)]
            mem.put_bytes(at, bytes(p))
            mem.put_bytes(at + TXS, struct.pack("<QQQ", len(arcs), tb, len(arcs)))
            key = bytes(p)
            if key in self.hash_of:
                raise X.EvidenceError("duplicate payload")
            self.hash_of[key] = (i, h(b["hash"]))
        mem.put_bytes(INPUT, struct.pack("<QQQ", len(items), buf, len(items)))
        mem.put_bytes(REQUEST, h(want) + struct.pack("<Q", floor))
        mem.put_bytes(OUT, bytes(24))

    def convert(self, items, want, floor):
        self.build(items, want, floor)
        self.m.run(CONVERT, {X.RDI: OUT, X.RSI: INPUT, X.RDX: REQUEST})
        mem = self.m.memory
        first = mem.read(OUT, 8)
        row = {"allocs": self.allocs, "frees": self.frees, "drops": self.drops, "hashed": self.hashed,
               "drop_slow": self.drop_slow,
               "arc_strong_after": [[i, k, mem.read(a, 8)] for i, k, a in self.arcs]}
        if first == NICHE:
            row["out"] = "none"
            return row
        cap, ptr, n = first, mem.read(OUT + 8, 8), mem.read(OUT + 16, 8)
        self.regions["output"] = (ptr, ptr + ELEMENT * max(cap, 1))
        elements = []
        inputs = {v[0]: k for k, v in self.hash_of.items()}
        for e in range(n):
            at = ptr + ELEMENT * e
            payload = mem.bytes_at(at, PAYLOAD)
            source = self.hash_of.get(payload, (None,))[0]
            pcap, pptr, plen = (mem.read(at + PAYLOAD + 8 * j, 8) for j in range(3))
            pairs = []
            for k in range(plen):
                q = pptr + 0x28 * k
                pairs.append([mem.bytes_at(q, 32).hex()[:16], self.label(mem.read(q + 32, 8))])
            elements.append({"source": source, "payload_equal": source is not None and payload == inputs[source],
                             "pairs_cap": pcap, "pairs": pairs,
                             "hash": mem.bytes_at(at + PAYLOAD + 24, 32).hex()[:8]})
        row.update({"out": "some", "cap": cap, "len": n, "elements": elements})
        return row


def observations(image, patches=None):
    rows, seen = [], set()
    for name, items, want, floor in CASES:
        run = Run(image, patches)
        try:
            row = run.convert(items, want, floor)
        except (X.Halt, X.EvidenceError) as exc:
            row = {"halt": str(exc)}
        row["case"] = name
        rows.append(row)
        seen |= run.m.seen
    return rows, seen


CONTROLS = [
    ("max_len_299", [(0x4FAE315, "488d88d3feffff", "488d88d4feffff")]),
    ("min_len_2", [(0x4FAE31C, "4881f9d3feffff", "4881f9d4feffff")]),
    ("no_hash_check", [(0x4FAE4D1, "0f8517040000", "660f1f440000")]),
    ("no_round_check", [(0x4FAE52D, "0f86bb030000", "660f1f440000")]),
    ("round_check_first", [(0x4FAE4F2, "743f", "6690")]),
    ("no_tx_count_check", [(0x4FAE53B, "0f85ba020000", "660f1f440000")]),
    ("no_tx_hash_check", [(0x4FAE694, "0f8554010000", "660f1f440000")]),
    ("sha3_padding", [(0x4FAE604, "66c78424280200000100", "66c78424280200000600")]),
    ("variant_a_link_0x60", [(0x4FAE74A, "b868000000", "b860000000")]),
]


def tsv_rows(rows):
    lines = ["case\tout\tlen\tcap\tsources\thash_calls\ttx_pairs\tdrops\tarc_strong_after"]
    for r in rows:
        if "halt" in r:
            lines.append("%s\thalt\t\t\t\t\t\t\t" % r["case"])
            continue
        els = r.get("elements", [])
        lines.append("\t".join([
            r["case"], r["out"], str(r.get("len", "")), str(r.get("cap", "")),
            ",".join(str(e["source"]) for e in els[:6]) + ("..%d" % els[-1]["source"] if len(els) > 6 else ""),
            str(len(r["hashed"])),
            ";".join(",".join(p[1] for p in e["pairs"]) for e in els[:3] if e["pairs"]),
            ",".join(d[0].replace("drop_", "") for d in r["drops"]),
            ",".join(str(s[2]) for s in r["arc_strong_after"]),
        ]))
    return "\n".join(lines) + "\n"


def main():
    image = X.load_image()
    rows, seen = observations(image)
    start, end = image.exact_fde(CONVERT)
    listing = [r.va for r in X.decode_range(image, start, end)]
    coverage = {"instructions": len(listing), "executed": sum(1 for va in listing if va in seen)}
    print("coverage %#x" % CONVERT, json.dumps(coverage, sort_keys=True))
    halted = [r for r in rows if "halt" in r]
    for r in halted:
        print("HALT", r["case"], r["halt"])
    if halted:
        raise SystemExit(1)
    controls = []
    if "--self-test" in sys.argv or "--write" in sys.argv:
        for name, sites in CONTROLS:
            patches = {}
            for va, old, new in sites:
                old_b, new_b = bytes.fromhex(old), bytes.fromhex(new)
                at = image.offset(va)
                if image.blob[at:at + len(old_b)] != old_b:
                    raise SystemExit("control %s: bytes at %#x are %s" % (name, va, image.blob[at:at + len(old_b)].hex()))
                patches.update({va + i: b for i, b in enumerate(new_b)})
            mutated, _ = observations(image, patches)
            changed = [b["case"] for b, m in zip(rows, mutated) if b != m]
            controls.append({"name": name, "sites": [{"va": "%#x" % va, "old": o, "new": n} for va, o, n in sites],
                             "changed_cases": changed})
            print("control %-22s changed %d/%d cases: %s" % (name, len(changed), len(rows), ",".join(changed)))
            if not changed:
                raise SystemExit("control %s changed nothing" % name)
    tsv = tsv_rows(rows)
    doc = {
        "target": {"path": "artifacts/node/115/hl-node", "sha256": X.SHA256},
        "entry": "%#x" % CONVERT,
        "fde": ["%#x" % v for v in image.exact_fde(CONVERT)],
        "coverage": coverage,
        "real": sorted("%#x" % v for v in REAL),
        "scripted": dict({"%#x" % PAYLOAD_HASH: "payload hash: the case's hash of the payload bytes"},
                         **{"%#x" % k: v + ": recorded" for k, v in DROPS.items()}),
        "cases": rows,
        "controls": controls,
        "vectors_sha256": hashlib.sha256(tsv.encode()).hexdigest(),
    }
    text = json.dumps(doc, indent=1, sort_keys=True) + "\n"
    if "--write" in sys.argv:
        (HERE / "vectors.tsv").write_text(tsv)
        (HERE / "records.json").write_text(text)
    else:
        if (HERE / "vectors.tsv").read_text() != tsv:
            raise SystemExit("vectors.tsv differs from the replay")
        retained = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_224_0234)
        if retained["cases"] != json.loads(json.dumps(rows)):
            raise SystemExit("records.json cases differ from the replay")
        if controls and retained["controls"] != controls:
            raise SystemExit("records.json controls differ")
    print(tsv, end="")
    print("cases=%d controls=%d vectors_sha256=%s" % (len(rows), len(controls), doc["vectors_sha256"]))


if __name__ == "__main__":
    main()
