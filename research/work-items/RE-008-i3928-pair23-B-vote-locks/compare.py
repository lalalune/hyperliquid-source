"""RE-008 #3928. Offline differential check for the governance lock update.

Run from the checkout root. Neither captured nor rebuilt x86 is native code here.
Only the system memcmp is represented by a Python contract.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

import capstone

sys.path.insert(0, str(Path("tools").resolve()))
import x86_115 as x86

HERE = Path(__file__).resolve().parent
PRIOR = Path("research/work-items/RE-008-staking-vote-locks-4221ca0")
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LOCK, SEARCH, STEP, VOTE = 0x4221CA0, 0x4551930, 0x4505A10, 0x3C33F10
MEMCMP, FAKE = 0x64DFB50, 0x7E000000
EXTENTS = {LOCK: 668, SEARCH: 455, STEP: 581, VOTE: 2462}
# Independent address space of the three Rust sections and their referenced slots.
RUST = {LOCK: 0x10000, SEARCH: 0x11000, STEP: 0x12000, MEMCMP: 0x13000,
        0x648F338: 0x13100, 0x648F350: 0x13120, 0x64DF830: 0x13140}


def require(value, reason):
    if not value:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def bind(raw, edges, base, addr):
    out = bytearray(raw)
    for offset, kind, _, ref in edges:
        require(kind in (2, 4, 9) and out[offset:offset+4] == bytes(4), "relocation")
        struct.pack_into("<i", out, offset, addr[ref] - (base + offset + 4))
    return bytes(out)


class RustSections:
    """Only STT_FUNC bytes from the earlier clean-room object, no ELF fallback."""

    def __init__(self, raws, edges):
        self.blob = bytearray()
        self.ranges = []
        for va, data in raws.items():
            start = RUST[va]
            self.ranges.append((start, start + len(data), len(self.blob)))
            self.blob.extend(bind(data, edges[va], start, RUST))
            self.blob.extend(bytes(16))  # decoder lookahead, never a valid instruction start

    def offset(self, va):
        for start, end, pos in self.ranges:
            if start <= va < end:
                return pos + va - start
        raise x86.EvidenceError(f"outside Rust sections {va:#x}")


def inspect(image):
    doc_raw = (PRIOR / "census.json").read_bytes()
    require(sha(doc_raw) == "911e059edb34a627e75167b4645d361b3e4737f6c4bd1b6587bc9acd483a212d",
            "comparison record")
    doc = json.loads(doc_raw)
    record, = doc["records"]
    require(doc["target_sha256"] == DIGEST, "target")
    raw = {LOCK: (PRIOR / "bodies.bin").read_bytes()}
    require(sha(raw[LOCK]) == record["source_body_sha256"] and len(raw[LOCK]) == 667, "Rust lock")
    rels = {LOCK: [(*edge, dst) for edge, dst in
                   zip(record["calls"], [MEMCMP, SEARCH, STEP, STEP], strict=True)]}
    placed = doc["placed"]
    for site in (SEARCH, STEP):
        helper = placed[hex(site)]
        require(all(s == helper["symbol"] for _, _, s, dst in rels[LOCK] if dst == site),
                "Rust helper symbol")
        raw[site] = bytes.fromhex(helper["raw"])
        rels[site] = helper["bindings"]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    native, decoded = {}, {}
    for va, n in EXTENTS.items():
        require(image.exact_fde(va) == (va, va+n), f"target FDE {va:#x}")
        off = image.offset(va)
        native[va] = image.blob[off:off+n]
        insns = list(md.disasm(native[va], va))
        require(sum(i.size for i in insns) == n, "partial decoding")
        decoded[va] = {i.address: i for i in insns}
    require(native[LOCK].hex() == record["target"], "target lock")
    for va in (SEARCH, STEP):
        refs = {r[3]: r[3] for r in rels[va]}
        require(bind(raw[va], rels[va], va, refs) == native[va], "helper bytes")
    edges = []
    for va, site, dest in [(VOTE, 0x3C3423D, LOCK), (LOCK, 0x4221D91, SEARCH),
                           (LOCK, 0x4221EA7, STEP), (LOCK, 0x4221EDF, STEP)]:
        i = decoded[va][site]
        require((i.mnemonic, i.op_str) == ("call", hex(dest)), "call target")
        edges.append([hex(site), i.bytes.hex(), hex(dest)])
    i = decoded[LOCK][0x4221CE0]
    require(i.bytes[:3] == b"\x48\x8b\x2d" and
            i.address + 7 + struct.unpack_from("<i", i.bytes, 3)[0] == MEMCMP, "memcmp slot")
    require(decoded[LOCK][0x4221D31].bytes == b"\xff\xd5", "call rbp")
    slot, = (r for r in image.relocations() if r[0] == MEMCMP)
    require(slot[1:3] == (6, 0), "GLOB_DAT")
    dynsym = image.named[".dynsym"]
    name, = struct.unpack_from("<I", image.blob, dynsym["offset"] + 24 * slot[3])
    pos = image.named[".dynstr"]["offset"] + name
    require(image.blob[pos:pos+7] == b"memcmp\0", "dynamic symbol")
    print("direct call VA, bytes, destination", edges)
    print("0x4221ce0", i.bytes.hex(), "0x4221d31 ffd5 -> GLOB_DAT memcmp", hex(MEMCMP))
    for va in raw:
        print(hex(va), "target", len(native[va]), sha(native[va]), "Rust", len(raw[va]), sha(raw[va]))
    return RustSections(raw, rels), decoded


def memcmp(m):
    size = m.regs[x86.RDX]
    require(size == 20, "address width")
    left, right = (m.memory.bytes_at(m.regs[reg], size) for reg in (x86.RDI, x86.RSI))
    m.regs[x86.RAX] = ((left > right) - (left < right)) & x86.MASK[8]


class TracedMemory(x86.Memory):
    def bytes_at(self, addr, count):
        if self.deadline <= addr < self.deadline + 12:
            self.reads.append((addr - self.deadline, count))
        return super().bytes_at(addr, count)

    def write(self, addr, count, value):
        if x86.HEAP_BASE <= addr < x86.HEAP_BASE + x86.HEAP_SIZE:
            self.stores.append((addr - x86.HEAP_BASE, count))
        super().write(addr, count, value)


def machine(image, rust=False, patches=None):
    m = x86.Machine(image, patches=patches)
    m.memory = TracedMemory(image)
    m.memory.statics[RUST[MEMCMP] if rust else MEMCMP] = FAKE
    m.slots[FAKE] = memcmp
    m.real = {RUST[va] if rust else va for va in (SEARCH, STEP)}
    return m


def key(index):
    return index.to_bytes(20, "big")


def words(*seq):
    return struct.pack("<" + "Q" * len(seq), *seq)


def stamp(t):
    return struct.pack("<iII", *t)


# Raw stress values for the signed and unsigned comparisons, not calendar inputs.
DATES = [(-1, 86399, 999999999), (1, 0, 0), (1, 1, 0), (1, 1, 1),
         (1, 1, 999999999), (2, 0, 0), (1, 0x80000000, 0), (1, 1, 0xFFFFFFFF)]


class Fixture:
    def __init__(self):
        self.data = bytearray()
        self.locks = []

    def alloc(self, n):
        pos = len(self.data)
        self.data.extend(b"\xa5" * ((n+7) & ~7))
        return x86.HEAP_BASE + pos

    def put(self, addr, raw):
        pos = addr - x86.HEAP_BASE
        require(0 <= pos <= len(self.data) - len(raw), "fixture bounds")
        self.data[pos:pos+len(raw)] = raw

    def rows(self, how, stride, items, watched=False):
        def write(addr, item):
            require(len(item) == stride, "value width")
            self.put(addr, item)
            if watched:
                self.locks.append(addr + 8 - x86.HEAP_BASE)

        n = len(items)
        if how in ("ring", "wrap"):
            cap = n + 2
            head = 0 if how == "ring" else cap - 1
            buf = self.alloc(cap * (stride+24))
            for index, (k, item) in enumerate(items):
                addr = buf + ((index + head) % cap) * (stride+24)
                self.put(addr, key(k))
                write(addr + 24, item)
            return words(cap, buf, head, n)
        if how == "null":
            require(n == 0, "null tree")
            return words(1 << 63, 0, 0, 0)
        # A height-two tree has 11 rows per internal child and 5 rows per leaf.
        # Two children, each with 12 leaves, plus one root separator gives 143.
        height = {"leaf": 0, "tree": 1, "deep": 2}[how]
        it = iter(items)
        edges = 8 + 11 * (stride + 20) + 4

        def node(h, parent=0, ix=0):
            count = n if not height else (1 if h == height else 11 if h else 5)
            require(0 <= count <= 11, "node capacity")
            addr = self.alloc(edges + (96 if h else 0))
            self.put(addr + (0x160 if stride == 32 else 0), words(parent))
            self.put(addr + edges - 4, struct.pack("<HH", ix, count))
            for i in range(count + 1):
                if h:
                    self.put(addr + edges + i*8, words(node(h-1, addr, i)))
                if i < count:
                    k, item = next(it)
                    self.put(addr + 8 + 11*stride + 20*i, key(k))
                    write(addr + (0 if stride == 32 else 8) + i*stride, item)
            return addr

        root = node(height)
        require(next(it, None) is None, "unplaced item")
        return words(1 << 63, root, height, n)


def fixture(outer, inner, n, who, moment):
    f = Fixture()
    count = {"null": 0, "leaf": 5, "tree": 11, "deep": 143}.get(outer, 7)
    state, user, deadline = f.alloc(64), f.alloc(20), f.alloc(12)
    f.put(user, key(who))
    f.put(deadline, stamp(moment))
    owners = []
    for owner in range(1, count + 1):
        watch = who == owner
        rows = []
        for i in range(n if watch else 2):
            value = words((owner << 48) + i) + stamp(DATES[i % len(DATES)]) + b"tail"
            rows.append((i+1, value))
        owners.append((owner, f.rows(inner if watch else "ring", 24, rows, watch)))
    f.put(state, f.rows(outer, 32, owners))
    expected = f.data.copy()
    for pos in f.locks:
        old = struct.unpack_from("<iII", f.data, pos)
        expected[pos:pos+12] = stamp(max(old, moment))
    return f.data, {x86.RDI: state, x86.RSI: user, x86.RDX: deadline}, expected, f.locks


def evaluate(m, entry, case):
    data, args, expected, locks = fixture(*case)
    m.memory.reset()
    m.memory.stores = []
    m.memory.deadline = args[x86.RDX]
    m.memory.reads = []
    m.memory.put_bytes(x86.HEAP_BASE, data)
    m.run(entry, args)
    actual = m.memory.bytes_at(x86.HEAP_BASE, len(data))
    if not m.patches:
        require(m.memory.stores == [slot for pos in locks for slot in ((pos+8, 4), (pos, 8))],
                "unexpected store order/width " + str(case))
    return actual, expected, len(locks), sum(data[p:p+12] != actual[p:p+12] for p in locks)


def cases():
    for outer, owner in [("ring", 1), ("wrap", 7), ("leaf", 3), ("tree", 1),
                         ("tree", 6), ("tree", 11), ("deep", 72), ("deep", 143)]:
        for inner, n in [("ring", 0), ("wrap", 1), ("wrap", 8), ("ring", 64),
                         ("null", 0), ("leaf", 0), ("leaf", 11), ("tree", 11), ("deep", 143)]:
            for day in (DATES[3], DATES[0], DATES[5]):
                yield outer, inner, n, owner, day
    for outer in ["null", "leaf", "wrap", "tree", "deep"]:
        for who in (0, 144):
            yield outer, "ring", 0, who, DATES[3]
    for date in DATES:
        yield "wrap", "wrap", 8, 3, date


def controls(image, rust):
    for machine_image, is_rust, start in [(image, False, LOCK), (rust, True, RUST[LOCK])]:
        offset = machine_image.offset(start)
        raw = machine_image.blob[offset:offset+(667 if is_rust else 668)]
        for name, old, new in [
            ("day signed to unsigned", "0f9cc1", "0f92c1"),
            ("second unsigned to signed", "0f92c1", "0f9cc1"),
            ("fraction below to signed less", "72ad" if is_rust else "72ab", "7cad" if is_rust else "7cab"),
            ("write into stake", "4883c208", "4883c204")]:
            before, after = bytes.fromhex(old), bytes.fromhex(new)
            require(raw.count(before) == 1, name)
            va = start + raw.index(before)
            patches = {va+i: b for i, b in enumerate(after)}
            mutant = machine(machine_image, is_rust, patches)
            actual, expected, _, _ = evaluate(mutant, start, ("wrap", "tree", 11, 3, DATES[3]))
            require(actual != expected, "undetected " + name)
            print("rejected", "Rust" if is_rust else "#115", hex(va), old, new, name)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    print(HERE.name, DIGEST, "python", sys.version.split()[0], "capstone", capstone.__version__)
    image = x86.load_image(expected=DIGEST)
    rust, decoded = inspect(image)
    target_m, rust_m = machine(image), machine(rust, True)
    rows = ["outer\tinner\tn\tuser\tdeadline_i32_u32_u32\tvisited\traised\tpost_fixture_sha256"]
    total = changed = 0
    empty = 0
    for case in cases():
        native, expected, n, raised = evaluate(target_m, LOCK, case)
        rebuilt, _, _, _ = evaluate(rust_m, RUST[LOCK], case)
        require(native == rebuilt == expected, str(case))
        if not n:
            require(not rust_m.memory.reads, "unexpected Rust deadline read")
            if case[3] in (0, 144):
                require(not target_m.memory.reads, "unexpected missing-user read")
            else:
                require(target_m.memory.reads == [(0, 4), (4, 4), (8, 4)], "empty deadline reads")
                empty += 1
        total += n
        changed += raised
        rows.append("\t".join(map(str, [*case[:4], ",".join(map(str, case[4])), n, raised, sha(native)])))
    print("empty user maps with three #115 deadline reads and zero Rust reads", empty)
    for va in (LOCK, SEARCH, STEP):
        seen = target_m.seen.intersection(decoded[va])
        print(hex(va), "target instruction starts reached", len(seen), "/", len(decoded[va]))
        if va == LOCK:
            missed = {a for a in decoded[va] if a not in seen}
            require(missed == {0x4221D5B, 0x4221EBD, 0x4221F17} and
                    all(decoded[va][a].mnemonic == "nop" for a in missed), "coverage")
            print("not reached", sorted(hex(a) for a in missed))
    controls(image, rust)
    results = ("\n".join(rows) + "\n").encode()
    path = HERE / "vectors.tsv"
    if args.write:
        path.write_bytes(results)
    require(results == path.read_bytes(), "vectors differ")
    print(len(rows)-1, "fixtures,", total, "selected rows,", changed, "deadlines raised")
    print("vectors.tsv", sha(results))


if __name__ == "__main__":
    main()
