#!/usr/bin/env python3
"""RE-012 #3911: replay the #115 producer 0x5b311b0, which builds the vector of boxed RPC exchange futures that
the SelectOk poll 0x5862980 then drives (RE-012-i3911-peer-select-ok). Its only caller is the consensus server
future 0x5a79730 (call at 0x5a7a262; take limit 2 stored at 0x5a7a23e).

The pinned node #115 bytes are interpreted offline by tools/x86_115.py; the binary is never executed.
Run as #115 code: 0x5b311b0 only. Scripted boundaries, inputs recorded:
- the allocator, slot 0x64df480 (-> 0x6355830), size in rdi: returns fresh heap blocks;
- the sized free, slot 0x64df4a0 (-> 0x635de30): recorded (pointer, size);
- memcpy, slot 0x64df508 (GLOB_DAT `memcpy`): copies;
- the vector grow 0x5963a10 (RawVec::grow_amortized for 8-byte elements): doubles, minimum 4, copies;
- the allocation-error handlers, slots 0x64df490 (-> 0x141e251) and 0x64df498 (-> 0x141e264): never reached.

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

PRODUCE = 0x5B311B0
GROW = 0x5963A10
CALLER, CALL_SITE, LIMIT_STORE = 0x5A79730, 0x5A7A262, 0x5A7A23E
ALLOC, FREE = 0x6355830, 0x635DE30
SLOT_TARGETS = {0x64DF480: ALLOC, 0x64DF4A0: FREE, 0x64DF490: 0x141E251, 0x64DF498: 0x141E264}
GLOB_SLOTS = {0x64DF508: "memcpy"}
OUT = X.HEAP_BASE + 0x100
ITER = X.HEAP_BASE + 0x200
CTX = X.HEAP_BASE + 0x300      # iterator +0x20: the filter context; its +0x20..+0x34 is the excluded record
CAPTURE = X.HEAP_BASE + 0x400  # iterator +0x38: 40 bytes copied into every future at +0x08
INPUT = X.HEAP_BASE + 0x1000
BLOCKS = X.HEAP_BASE + 0x10000
FUTURE_SIZE = 0x2A00
WORD = 0x5741524457415244       # iterator +0x30: copied into every future at +0x00
RECORD = 20


def _strict_object_pairs_212_2034(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def record(label):
    """A distinct 20-byte record per label; 'S' is the excluded one. Labels ending in a digit pattern differ
    from S in one byte only (see NEAR)."""
    if label in NEAR:
        base = bytearray(record("S"))
        base[NEAR[label]] ^= 0x01
        return bytes(base)
    seed = hashlib.sha256(label.encode()).digest()
    return seed[:RECORD]


# Records equal to S except for one byte, to test how much of the record is compared.
NEAR = {"S0": 0, "S15": 15, "S16": 16, "S19": 19}

# Each case: input labels, take limit, input capacity (default len, minimum 1 when nonempty).
CASES = [
    ("empty_cap0", [], 2, 0),
    ("empty_cap3", [], 2, 3),
    ("limit0", ["A", "B"], 0, None),
    ("one", ["A"], 2, None),
    ("two", ["A", "B"], 2, None),
    ("three_take_two", ["A", "B", "C"], 2, None),
    ("self_first", ["S", "A", "B"], 2, None),
    ("self_middle", ["A", "S", "B"], 2, None),
    ("self_last", ["A", "B", "S"], 2, None),
    ("self_twice_then_one", ["S", "S", "A"], 2, None),
    ("only_self", ["S"], 2, None),
    ("all_self", ["S", "S", "S"], 2, None),
    ("duplicates_kept", ["A", "A", "B"], 2, None),
    ("near_byte0", ["S0", "A"], 2, None),
    ("near_byte15", ["S15", "S"], 2, None),
    ("near_byte16", ["S", "S16"], 2, None),
    ("near_byte19", ["S19", "S0", "S"], 2, None),
    ("limit1_after_self", ["S", "A", "B"], 1, None),
    ("limit4", ["A", "S", "B", "C", "D", "E"], 4, None),
    ("limit5_grows", ["A", "B", "S", "C", "D", "E", "F"], 5, None),
    ("spare_capacity", ["A", "B", "C"], 2, 8),
]


class Run:
    def __init__(self, image, case, patches=None):
        self.image = image
        self.m = X.Machine(image, patches)
        self.name, self.labels, self.limit, cap = case
        self.cap = len(self.labels) if cap is None else cap
        self.allocs, self.frees, self.grows = [], [], []
        self.cursor = BLOCKS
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
        m.real = frozenset({PRODUCE})
        m.calls = {GROW: self.grow}
        m.slots = {ALLOC: self.alloc, FREE: self.free, 0xF0000000 + 0x64DF508: self.memcpy,
                   0x141E251: self.unexpected("allocation error"), 0x141E264: self.unexpected("allocation error")}

    def glob_names(self):
        image = self.image
        dyn, dstr = image.named[".dynsym"], image.named[".dynstr"]
        for slot, kind, _, sym in image.relocations():
            if kind in (1, 6):
                name_at = struct.unpack_from("<I", image.blob, dyn["offset"] + 24 * sym)[0] + dstr["offset"]
                yield slot, image.blob[name_at:image.blob.index(b"\0", name_at)].decode()

    def unexpected(self, what):
        def hook(m):
            raise X.Halt("unexpected call: " + what)
        return hook

    def block(self, size):
        addr = self.cursor
        self.cursor += (size + 0xFF) & ~0xFF
        return addr

    def alloc(self, m):
        size = m.regs[X.RDI]
        addr = self.block(size)
        self.allocs.append(size)
        m.regs[X.RAX] = addr

    def free(self, m):
        ptr, size = m.regs[X.RDI], m.regs[X.RSI]
        self.frees.append(["input" if ptr == INPUT else "%#x" % ptr, size])

    def memcpy(self, m):
        dst, src, n = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
        if n:
            m.memory.put_bytes(dst, m.memory.bytes_at(src, n))
        m.regs[X.RAX] = dst

    def grow(self, m):
        raw, length, extra, align, elem = (m.regs[r] for r in (X.RDI, X.RSI, X.RDX, X.RCX, X.R8))
        cap, ptr = m.memory.read(raw, 8), m.memory.read(raw + 8, 8)
        new_cap = max(cap * 2, length + extra, 4)
        new = self.block(new_cap * elem)
        m.memory.put_bytes(new, m.memory.bytes_at(ptr, length * elem))
        m.memory.write(raw, 8, new_cap)
        m.memory.write(raw + 8, 8, new)
        self.grows.append([cap, length, extra, align, elem, new_cap])

    def run(self):
        mem = self.m.memory
        mem.put_bytes(X.HEAP_BASE, bytes(0x1000))
        excluded = record("S")
        ctx = bytearray(0x40)
        ctx[0x20:0x34] = excluded
        mem.put_bytes(CTX, bytes(ctx))
        capture = bytes(range(0x40, 0x68))
        mem.put_bytes(CAPTURE, capture)
        data = b"".join(record(label) for label in self.labels)
        mem.put_bytes(INPUT, data + bytes(16))
        end = INPUT + len(data)
        mem.put_bytes(ITER, struct.pack("<8Q", INPUT, INPUT, self.cap, end, CTX, self.limit, WORD, CAPTURE))
        mem.put_bytes(OUT, bytes([0xAA]) * 0x18)
        ret = self.m.run(PRODUCE, {X.RDI: OUT, X.RSI: ITER})
        if ret != OUT:
            raise X.Halt("return value %#x" % ret)
        cap, ptr, n = (mem.read(OUT + 8 * i, 8) for i in range(3))
        by_bytes = {record(label): label for label in set(self.labels) | {"S"}}
        produced, futures = [], []
        for i in range(n):
            box = mem.read(ptr + 8 * i, 8)
            rec = mem.bytes_at(box + 0x29D0, RECORD)
            produced.append(by_bytes.get(rec, rec.hex()))
            futures.append({
                "word0": mem.read(box, 8) == WORD,
                "capture": mem.bytes_at(box + 8, 40) == capture,
                "state_29f8": mem.read(box + 0x29F8, 1),
            })
        return {"case": self.name, "input": self.labels, "limit": self.limit, "input_cap": self.cap,
                "produced": produced, "out_cap": cap, "out_len": n, "empty_ptr": ptr if n == 0 else None,
                "futures": futures, "allocs": self.allocs, "frees": self.frees, "grows": self.grows}


def observations(image, patches=None):
    rows, seen = [], set()
    for case in CASES:
        run = Run(image, case, patches)
        try:
            row = run.run()
        except (X.Halt, X.EvidenceError) as exc:
            row = {"case": case[0], "halt": str(exc)}
        rows.append(row)
        seen |= run.m.seen
    return rows, seen


CONTROLS = [
    # The first scan's equality test: skip unequal records instead of equal ones.
    ("first_filter_inverted", [(0x5B3122F, "7545", "7445")]),
    # The later scans' equality test.
    ("later_filter_inverted", [(0x5B313A0, "750e", "740e")]),
    # No take decrement before a later scan.
    ("later_no_decrement", [(0x5B31366, "49ffcd", "0f1f00")]),
    # Drop the 4-byte tail of both comparisons: movdqa xmm3,xmm2 instead of pand xmm3,xmm2.
    ("compare_16_bytes", [(0x5B31221, "660fdbda", "660f6fda"), (0x5B31392, "660fdbda", "660f6fda")]),
    # The future's state byte at +0x29f8 for later futures.
    ("later_state_byte", [(0x5B31408, "c68424602a000000", "c68424602a000001")]),
]


def caller_evidence(image):
    """Static checks on the only caller: the call, the take limit 2 and the empty-vector branch."""
    out = {}
    start, end = image.fde(CALL_SITE)
    out["caller_fde"] = ["%#x" % start, "%#x" % end]
    if start != CALLER:
        raise SystemExit("caller FDE starts at %#x" % start)
    def read(va, count):
        return bytes(image.blob[image.offset(va):image.offset(va) + count])
    # The caller has instructions the interpreter's decoder lacks, so only the checked ones are decoded.
    rows = {va: X.decode(read, va) for va in (0x5A7A26E, 0x5A7A275, 0x5A7A278, 0x5A7A4D6, 0x5A7A505)}
    at = image.offset(CALL_SITE)
    if image.blob[at] != 0xE8 or CALL_SITE + 5 + struct.unpack_from("<i", image.blob, at + 1)[0] != PRODUCE:
        raise SystemExit("no call to the producer at %#x" % CALL_SITE)
    limit = image.blob[image.offset(LIMIT_STORE):image.offset(LIMIT_STORE) + 12]
    if limit.hex() != "48c78424a800000002000000":
        raise SystemExit("limit store is %s" % limit.hex())
    out["limit_store"] = {"va": "%#x" % LIMIT_STORE, "bytes": limit.hex(), "value": 2, "iterator_offset": "0x28"}
    callers = []
    text_addr, text = image.text_bytes()
    for i in range(len(text) - 5):
        if text[i] == 0xE8 and text_addr + i + 5 + struct.unpack_from("<i", text, i + 1)[0] == PRODUCE:
            callers.append("%#x" % (text_addr + i))
    out["direct_calls_to_producer"] = callers
    if callers != ["%#x" % CALL_SITE]:
        raise SystemExit("unexpected callers %s" % callers)
    # After the call: the produced length (+0x138) zero skips the SelectOk poll (0x5a7a278 -> 0x5a7a4d6),
    # which frees the vector and sets r14b = 0x12 at 0x5a7a505.
    want = {0x5A7A26E: "mov", 0x5A7A275: "test", 0x5A7A278: "jcc", 0x5A7A4D6: "mov", 0x5A7A505: "mov"}
    for va, op in want.items():
        if va not in rows or rows[va].op != op:
            raise SystemExit("caller instruction at %#x is not %s" % (va, op))
    if rows[0x5A7A278].target != 0x5A7A4D6:
        raise SystemExit("empty branch target")
    b = image.blob[image.offset(0x5A7A505):image.offset(0x5A7A505) + 3]
    if b.hex() != "41b612":
        raise SystemExit("empty-path tag bytes %s" % b.hex())
    out["empty_branch"] = {"test": "0x5a7a275", "jump": "0x5a7a278 -> 0x5a7a4d6", "tag_store": "0x5a7a505 mov r14b,0x12"}
    label = image.blob[image.offset(0x93B24D):image.offset(0x93B24D) + 0x14].decode()
    out["label_0x93b24d"] = label
    return out


def tsv_rows(rows):
    lines = ["case\tinput\tlimit\tinput_cap\tproduced\tout_cap\tfutures_ok\tallocs\tfrees\tgrows"]
    for r in rows:
        if "halt" in r:
            lines.append("%s\thalt\t\t\t\t\t\t\t\t" % r["case"])
            continue
        fut_ok = all(f["word0"] and f["capture"] and f["state_29f8"] == 0 for f in r["futures"])
        lines.append("\t".join([
            r["case"], ",".join(r["input"]), str(r["limit"]), str(r["input_cap"]), ",".join(r["produced"]),
            str(r["out_cap"]), "yes" if fut_ok else "no", ",".join(map(str, r["allocs"])),
            ",".join("%s:%d" % (f[0], f[1]) for f in r["frees"]),
            ";".join(",".join(map(str, g)) for g in r["grows"]),
        ]))
    return "\n".join(lines) + "\n"


def main():
    image = X.load_image()
    rows, seen = observations(image)
    halted = [r for r in rows if "halt" in r]
    for r in halted:
        print("HALT", r["case"], r["halt"])
    if halted:
        raise SystemExit(1)
    start, end = image.exact_fde(PRODUCE)
    listing = [r.va for r in X.decode_range(image, start, end)]
    coverage = {"instructions": len(listing), "executed": sum(1 for va in listing if va in seen)}
    print("coverage %#x" % PRODUCE, json.dumps(coverage, sort_keys=True))
    caller = caller_evidence(image)
    print("caller", json.dumps(caller, sort_keys=True))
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
        "entry": "%#x" % PRODUCE,
        "fde": ["%#x" % v for v in (start, end)],
        "coverage": coverage,
        "caller": caller,
        "records": {label: record(label).hex() for label in sorted({l for c in CASES for l in c[1]} | {"S"})},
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
        retained = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_212_2034)
        if retained["cases"] != json.loads(json.dumps(rows)):
            raise SystemExit("records.json cases differ from the replay")
        if controls and retained["controls"] != controls:
            raise SystemExit("records.json controls differ")
    print(tsv, end="")
    print("cases=%d controls=%d vectors_sha256=%s" % (len(rows), len(controls), doc["vectors_sha256"]))


if __name__ == "__main__":
    main()
