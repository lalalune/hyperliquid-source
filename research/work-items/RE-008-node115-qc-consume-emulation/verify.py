#!/usr/bin/env python3
"""RE-008 #3926: emulate node #115 QC consumption at 0x2e08750 and its
certified-hash check at 0x2e1fe30 (with the ring search 0x24c5f50) over
exact vectors.

Target: Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured binary is never executed: tools/x86_115.py interprets its
instruction bytes with stubbed callees. The default mode re-derives every
vector and control and compares them with the retained record.tsv,
process.tsv, controls.tsv and facts.tsv; --write regenerates those files.
"""
from __future__ import annotations

import argparse
import hashlib
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

PROCESS_QC, RECORD, SEARCH = 0x2E08750, 0x2E1FE30, 0x24C5F50
EXTENTS = {PROCESS_QC: 0x2E089F4, RECORD: 0x2E20047, SEARCH: 0x24C606C}
UPSERT, ADVANCE, DYING_NEXT = 0x2CACDB0, 0x2E19920, 0x2448AA0
SLOT_LOG, SLOT_FREE, SLOT_FMT_U64, SLOT_FMT_HASH = 0x64E0B18, 0x64DF4A0, 0x64E87E0, 0x64E87E8
SLOT_TARGETS = {SLOT_LOG: 0x150B310, SLOT_FREE: 0x635DE30, SLOT_FMT_U64: 0x457CEE0,
                SLOT_FMT_HASH: 0x5BB78F0}
OUTER_TEMPLATE, TEMPLATE, PREFIX = 0x43B857, 0x449E8C, 0x6451C48
LOC_CONFLICT, LOC_MISS = 0x6451C58, 0x6451C70
STR_FMT, ARGS_FMT = 0x24A7C50, 0x2600610
NICHE = 0x8000000000000000
U64 = (1 << 64) - 1

STATE = x.HEAP_BASE + 0x10000
STATE_SIZE = 0x1000
OBJ = STATE + 0xB8          # 0x2e0876b: rdi = state + 0xb8 for 0x2e1fe30
QC = x.HEAP_BASE + 0x20000
RING = x.HEAP_BASE + 0x30000
NODES = x.HEAP_BASE + 0x40000
NODE_STRIDE = 0x400
HASHBUF = x.HEAP_BASE + 0x50000
SIGS_OLD, SIGS_NEW = x.HEAP_BASE + 0x60000, x.HEAP_BASE + 0x68000


class Mismatch(Exception):
    pass


def require(cond, what):
    if not cond:
        raise Mismatch(what)


def h(label):
    return hashlib.sha256(label.encode()).digest()


def flip(data, index):
    out = bytearray(data)
    out[index] ^= 0x01
    return bytes(out)


# ---------------------------------------------------------------- static facts

def static_facts(img):
    rows = []
    for start, end in sorted(EXTENTS.items()):
        got = img.exact_fde(start)
        require(got == (start, end), f"FDE extent {start:#x}")
        body = img.blob[img.offset(start):img.offset(start) + end - start]
        rows.append(("fde", f"{start:#x}", f"{end:#x}", str(end - start), hashlib.sha256(body).hexdigest()))
    rel = img.relative()
    for slot, target in sorted(SLOT_TARGETS.items()):
        require(rel.get(slot) == target, f"relative slot {slot:#x}")
        rows.append(("slot", f"{slot:#x}", f"{target:#x}", "R_X86_64_RELATIVE", "-"))
    for loc in (LOC_CONFLICT, LOC_MISS):
        path, line, col = img.location(loc, rel)
        rows.append(("location", f"{loc:#x}", path, str(line), str(col)))
    size = struct.unpack_from("<Q", img.blob, img.offset(PREFIX) + 8)[0]
    start = img.offset(rel[PREFIX])
    prefix = bytes(img.blob[start:start + size]).decode()
    rows.append(("str", f"{PREFIX:#x}", f"{rel[PREFIX]:#x}", str(size), prefix))
    for va, count in ((TEMPLATE, 4), (OUTER_TEMPLATE, 1)):
        rows.append(("template", f"{va:#x}", str(count), decode_template(img, va, count), "-"))
    return rows


def decode_template(img, va, args):
    """Read a compact fmt template: 0xc0 marks an argument, a following byte < 0x80
    gives the literal length, 0x00 after an argument ends the template."""
    data = img.blob[img.offset(va):img.offset(va) + 256]
    out, pos, seen = [], 0, 0
    while True:
        byte = data[pos]
        pos += 1
        if byte == 0xC0:
            out.append("{}")
            seen += 1
            continue
        if byte == 0:
            break
        require(byte < 0x80, f"template byte {byte:#x} at {va + pos - 1:#x}")
        out.append(data[pos:pos + byte].decode())
        pos += byte
    require(seen == args, f"template argument count at {va:#x}")
    return "".join(out)


# ---------------------------------------------------------------- machine set-up

class Run:
    def __init__(self, img, patches=None, advance_rax=1):
        self.img = img
        self.events = []
        m = x.Machine(img, patches)
        m.real = frozenset({RECORD, SEARCH})
        for slot, target in SLOT_TARGETS.items():
            m.memory.statics[slot] = target
        m.calls[UPSERT] = self.on_upsert
        m.calls[ADVANCE] = self.on_advance
        m.calls[DYING_NEXT] = self.on_dying_next
        m.slots[SLOT_TARGETS[SLOT_LOG]] = self.on_log
        m.slots[SLOT_TARGETS[SLOT_FREE]] = self.on_free
        m.memory.reset()
        self.m = m
        self.advance_rax = advance_rax
        self.iterators = {}

    # Stubs record their arguments; none of them writes caller state.
    def on_upsert(self, cpu):
        r, mem = cpu.regs, cpu.memory
        self.events.append(("upsert", r[x.RDI] - OBJ, r[x.RSI], mem.bytes_at(r[x.RDX], 32).hex(), r[x.RCX]))

    def on_log(self, cpu):
        r, mem = cpu.regs, cpu.memory
        data, fn = mem.read(r[x.RDX], 8), mem.read(r[x.RDX] + 8, 8)
        template, args = mem.read(data, 8), mem.read(data + 8, 8)
        pairs = [(mem.read(args + 16 * i, 8), mem.read(args + 16 * i + 8, 8)) for i in range(4)]
        require(r[x.RSI] == OUTER_TEMPLATE and fn == ARGS_FMT and template == TEMPLATE, "log shape")
        require([p[1] for p in pairs] == [STR_FMT, SLOT_TARGETS[SLOT_FMT_U64]] + [SLOT_TARGETS[SLOT_FMT_HASH]] * 2,
                "log formatter functions")
        require(pairs[0][0] == PREFIX and r[x.RCX] == LOC_CONFLICT, "log prefix and Location")
        self.events.append(("log", mem.read(pairs[1][0], 8), mem.bytes_at(pairs[2][0], 32).hex(),
                            mem.bytes_at(pairs[3][0], 32).hex(), mem.bytes_at(r[x.RDI], 0x16).hex()))

    def on_advance(self, cpu):
        r = cpu.regs
        self.events.append(("advance", r[x.RDI] - STATE, r[x.RSI], cpu.memory.read(r[x.RDX], 8)))
        cpu.regs[x.RAX] = self.advance_rax

    def on_free(self, cpu):
        r = cpu.regs
        self.events.append(("free", r[x.RDI], r[x.RSI], r[x.RDX]))

    def on_dying_next(self, cpu):
        # Contract stand-in for the BTree IntoIter step: Some while the length word
        # at iterator +0x40 is non-zero, then None. The real helper is not run.
        r, mem = cpu.regs, cpu.memory
        it = r[x.RSI]
        if it not in self.iterators:
            words = [mem.read(it + 8 * i, 8) for i in range(9)]
            self.iterators[it] = 0
            self.events.append(("drop_tree", tuple(words)))
        self.iterators[it] += 1
        left = mem.read(it + 0x40, 8)
        if left:
            mem.write(it + 0x40, 8, left - 1)
            mem.write(r[x.RDI], 8, NODES + 0x3F000)
        else:
            mem.write(r[x.RDI], 8, 0)

    def calls_to_dying_next(self):
        return sum(self.iterators.values())


# ---------------------------------------------------------------- collections

def put_cache(run, cache):
    """Write the round->hash collection at obj+0xc0..+0xe0 (state+0x178)."""
    mem = run.m.memory
    kind = cache[0]
    if kind == "flat":
        _, cap, head, rows = cache
        require(len(rows) <= cap or cap == 0 and not rows, "ring rows")
        for i, (key, value) in enumerate(rows):
            at = RING + 40 * ((head + i) % cap)
            mem.write(at, 8, key)
            mem.put_bytes(at + 8, value)
        for off, word in zip((0xC0, 0xC8, 0xD0, 0xD8), (cap, RING if cap else 8, head, len(rows))):
            mem.write(OBJ + off, 8, word)
        return
    _, spec = cache
    if spec is None:
        root, height, count = 0, 0, 0
    else:
        made = []

        def make(node, parent, index):
            addr = NODES + len(made) * NODE_STRIDE
            made.append(addr)
            entries = node[0]
            mem.write(addr + 0x160, 8, parent)
            mem.write(addr + 0x1C0, 2, index)
            mem.write(addr + 0x1C2, 2, len(entries))
            for i, (key, value) in enumerate(entries):
                mem.write(addr + 0x168 + 8 * i, 8, key)
                mem.put_bytes(addr + 32 * i, value)
            for i, child in enumerate(node[1] if len(node) > 1 else ()):
                mem.write(addr + 0x1C8 + 8 * i, 8, make(child, addr, i))
            return addr

        root = make(spec, 0, 0)
        height, probe = 0, spec
        while len(probe) > 1:
            height, probe = height + 1, probe[1][0]
        count = sum(1 for _ in tree_rows(spec))
    for off, word in zip((0xC0, 0xC8, 0xD0, 0xD8), (NICHE, root, height, count)):
        mem.write(OBJ + off, 8, word)


def tree_rows(node):
    entries = node[0]
    children = node[1] if len(node) > 1 else None
    for i, entry in enumerate(entries):
        if children:
            yield from tree_rows(children[i])
        yield entry
    if children:
        yield from tree_rows(children[-1])


def logical_rows(cache):
    if cache[0] == "flat":
        return list(cache[3])
    return [] if cache[1] is None else list(tree_rows(cache[1]))


def describe_cache(cache):
    if cache[0] == "flat":
        return f"flat:cap={cache[1]},head={cache[2]}"
    if cache[1] is None:
        return "tree:root=0"
    height, probe = 0, cache[1]
    while len(probe) > 1:
        height, probe = height + 1, probe[1][0]
    return f"tree:height={height}"


def rows_text(rows):
    return ",".join(f"{k}={v.hex()}" for k, v in rows) or "-"


# ---------------------------------------------------------------- record vectors

A, B, C = (h(f"block-{n}") for n in "abc")
BIG = [(1, h("k1")), (NICHE, h("k63")), (U64, h("kmax"))]


def record_cases():
    three = [(5, A), (7, B), (9, C)]
    leaf3 = (three,)
    tree2 = ([(20, h("t20"))], [([(10, h("t10")), (15, h("t15"))],), ([(25, h("t25")), (30, h("t30"))],)])
    cases = [
        ("R01", ("flat", 0, 0, []), 7, A),
        ("R02", ("tree", None), 7, A),
        ("R03", ("flat", 4, 0, three), 7, B),
        ("R04", ("flat", 4, 0, three), 7, flip(B, 31)),
        ("R05", ("flat", 4, 0, three), 7, flip(B, 0)),
        ("R06", ("flat", 4, 0, three), 7, flip(B, 16)),
        ("R07", ("flat", 4, 0, three), 8, B),
        ("R08", ("flat", 4, 0, three), 4, A),
        ("R09", ("flat", 4, 0, three), 10, C),
        ("R10", ("flat", 4, 3, three), 5, A),
        ("R11", ("flat", 4, 3, three), 9, flip(C, 15)),
        ("R12", ("flat", 4, 3, three), 6, A),
        ("R13", ("flat", 4, 2, three), 9, C),
        ("R14", ("tree", leaf3), 7, B),
        ("R15", ("tree", leaf3), 7, flip(B, 31)),
        ("R16", ("tree", leaf3), 8, B),
        ("R17", ("tree", tree2), 20, h("t20")),
        ("R18", ("tree", tree2), 30, h("t30")),
        ("R19", ("tree", tree2), 10, flip(h("t10"), 17)),
        ("R20", ("tree", tree2), 22, A),
        ("R21", ("tree", tree2), 35, A),
        ("R22", ("tree", tree2), 5, A),
        ("R23", ("flat", 3, 0, BIG), NICHE, h("k63")),
        ("R24", ("flat", 3, 0, BIG), U64, flip(h("kmax"), 1)),
        ("R25", ("flat", 3, 0, BIG), NICHE - 1, A),
        ("R26", ("tree", (BIG,)), NICHE, flip(h("k63"), 30)),
        ("R27", ("tree", (BIG,)), NICHE - 1, A),
    ]
    # Wrapped ring whose second slice (physical 0..5) is searched by the first loop of 0x24c5f50.
    seven = [(k, h(f"even-{k}")) for k in range(2, 16, 2)]
    for ident, key, value in (("R28", 12, h("even-12")), ("R29", 13, A), ("R30", 6, h("even-6")),
                              ("R31", 4, h("even-4")), ("R32", 14, flip(h("even-14"), 7)),
                              ("R33", 1, A), ("R34", 16, A), ("R35", 8, flip(h("even-8"), 24))):
        cases.append((ident, ("flat", 8, 6, seven), key, value))
    return cases


def run_record(img, case, patches=None):
    ident, cache, key, value = case
    run = Run(img, patches)
    put_cache(run, cache)
    run.m.memory.put_bytes(HASHBUF, value)
    before = run.m.memory.bytes_at(STATE, STATE_SIZE)
    run.m.run(RECORD, {x.RDI: OBJ, x.RSI: key, x.RDX: HASHBUF})
    require(run.m.memory.bytes_at(STATE, STATE_SIZE) == before, f"{ident}: state written")
    return run.events


def classify_record(events, key, value):
    if not events:
        return "equal", "-"
    require(len(events) == 1, "one effect per lookup")
    ev = events[0]
    if ev[0] == "log":
        require(ev[1] == key and ev[2] == value.hex(), "log round and incoming hash")
        return "conflict", ev[3]
    require(ev[0] == "upsert" and ev[1] == 0xA0 and ev[2] == key and ev[3] == value.hex()
            and ev[4] == LOC_MISS, "upsert arguments")
    return "miss", "-"


def record_table(img, patches=None):
    out = []
    for case in record_cases():
        ident, cache, key, value = case
        try:
            outcome, existing = classify_record(run_record(img, case, patches), key, value)
        except (x.Halt, x.EvidenceError, Mismatch) as exc:
            outcome, existing = "halt:" + str(exc).split(":")[0].replace(" ", "_"), "-"
        out.append((ident, describe_cache(cache), rows_text(logical_rows(cache)), str(key), value.hex(),
                    outcome, existing))
    return out


# ---------------------------------------------------------------- process_qc vectors

def ring(cap, length=None):
    return ("ring", cap, 0 if length is None else length)


def tree(length, root=True):
    return ("tree", length, root)


def qc_bytes(round_, marker, sigs, ptr):
    if sigs[0] == "ring":
        head = (sigs[1], ptr if sigs[1] else 8, 0, sigs[1] if sigs[2] == 0 else sigs[2])
    else:
        head = (NICHE, ptr if sigs[2] else 0, 1 if sigs[2] else 0, sigs[1])
    return struct.pack("<4Q", *head) + struct.pack("<5Q", marker, 77, round_, 19, 99) + h(f"qc-{marker}")


def process_cases():
    empty = ("flat", 0, 0, [])
    return [
        ("P01", 5, ring(2), 7, ring(1), 1, empty),
        ("P02", 7, ring(2), 7, ring(3), 0, empty),
        ("P03", 7, ring(2), 5, ring(3), 1, empty),
        ("P04", 5, tree(3), 7, ring(1), 1, empty),
        ("P05", 5, tree(0, root=False), 7, ring(1), 0, empty),
        ("P06", 5, ring(0), 7, ring(1), 1, empty),
        ("P07", 7, ring(2), 5, tree(2), 0, empty),
        ("P08", 7, ring(2), 5, tree(0, root=False), 1, empty),
        ("P09", 7, ring(2), 5, ring(0), 1, empty),
        ("P10", NICHE, ring(1), 1, ring(1), 1, empty),
        ("P11", U64 - 1, ring(1), U64, ring(1), 1, empty),
        ("P12", U64, ring(1), U64, ring(1), 1, empty),
        ("P13", 5, ring(1), 7, ring(1), 1, ("flat", 2, 1, [(7, A), (9, C)])),
        ("P14", 7, ring(1), 5, ring(1), 0, ("tree", ([(5, h("qc-2"))],))),
        ("P15", 0, ring(1), 0, ring(1), 1, ("tree", None)),
    ]


def sigs_text(sigs):
    if sigs[0] == "ring":
        return f"ring:cap={sigs[1]}"
    return f"tree:len={sigs[1]}" + ("" if sigs[2] else ",root=0")


def run_process(img, case, patches=None):
    ident, high, old_sigs, round_, new_sigs, al, cache = case
    run = Run(img, patches, advance_rax=0xA5A5A5A5A5A5A500 | al)
    mem = run.m.memory
    put_cache(run, cache)
    old = qc_bytes(high, 1, old_sigs, SIGS_OLD)
    new = qc_bytes(round_, 2, new_sigs, SIGS_NEW)
    mem.put_bytes(STATE + 0x720, old)
    mem.put_bytes(QC, new)
    before = mem.bytes_at(STATE, STATE_SIZE)
    rax = run.m.run(PROCESS_QC, {x.RDI: STATE, x.RSI: QC})
    after = mem.bytes_at(STATE, STATE_SIZE)
    changed = [i for i in range(STATE_SIZE) if before[i] != after[i]]
    require(mem.bytes_at(QC, 0x68) == new, f"{ident}: incoming record written")
    stored = after[0x720:0x788]
    if stored == new:
        replaced = "yes"
    else:
        require(stored == old, f"{ident}: partial replacement")
        replaced = "no"
    require(all(0x720 <= i < 0x788 for i in changed), f"{ident}: write outside +0x720..+0x788")
    effects = []
    for ev in run.events:
        if ev[0] == "upsert":
            require(ev[1] == 0xA0 and ev[2] == round_ and ev[3] == new[0x48:].hex() and ev[4] == LOC_MISS,
                    f"{ident}: upsert")
            effects.append("upsert")
        elif ev[0] == "log":
            require(ev[1] == round_ and ev[2] == new[0x48:].hex(), f"{ident}: log")
            effects.append("log:" + ev[3][:16])
        elif ev[0] == "advance":
            require(ev[1] == 0, f"{ident}: advance state pointer")
            effects.append(f"advance:{ev[2]}:{ev[3]:#x}")
        elif ev[0] == "free":
            owner = "old" if ev[1] == SIGS_OLD else "new" if ev[1] == SIGS_NEW else f"{ev[1]:#x}"
            effects.append(f"free:{owner}:{ev[2]}:{ev[3]}")
        elif ev[0] == "drop_tree":
            # Iterator words: front tag, 0, root, height, back tag, 0, root, height, length.
            words = ev[1]
            if words[0] == 0:
                require(words[4] == 0 and words[8] == 0, f"{ident}: empty iterator")
                effects.append("drop_tree:empty")
            else:
                require(words[0] == words[4] == 1 and words[1] == words[5] == 0 and words[2:4] == words[6:8],
                        f"{ident}: iterator front and back")
                root = words[2]
                owner = "old" if root == SIGS_OLD else "new" if root == SIGS_NEW else f"{root:#x}"
                effects.append(f"drop_tree:{owner}:height={words[3]}:len={words[8]}")
    effects.append(f"next_calls={run.calls_to_dying_next()}")
    return replaced, effects, rax & 0xFF, new, old


def process_table(img, patches=None):
    out = []
    for case in process_cases():
        ident, high, old_sigs, round_, new_sigs, al, cache = case
        try:
            replaced, effects, ret, new, old = run_process(img, case, patches)
            row = (replaced, ";".join(effects), str(ret))
        except (x.Halt, x.EvidenceError, Mismatch) as exc:
            new = qc_bytes(round_, 2, new_sigs, SIGS_NEW)
            old = qc_bytes(high, 1, old_sigs, SIGS_OLD)
            row = ("halt", str(exc).split(":")[0].replace(" ", "_"), "-")
        out.append((ident, str(high), old[0x48:].hex(), sigs_text(old_sigs), str(round_), new[0x48:].hex(),
                    sigs_text(new_sigs), rows_text(logical_rows(cache)), str(al)) + row)
    return out


# ---------------------------------------------------------------- mutation controls

CONTROLS = [
    ("C01", 0x2E087A2, "76", "72", "jbe->jb: equal QC round replaces the payload"),
    ("C02", 0x2E0879E, "50", "48", "compare state+0x748 instead of +0x750"),
    ("C03", 0x2E08932, "48ffc5", "909090", "drop inc: advance receives tag 0x8000000000000000"),
    ("C04", 0x2E08946, "08", "10", "advance round argument from rsp+0x10"),
    ("C05", 0x2E1FE4D, "71", "70", "jno->jo: swap ring and tree arms"),
    ("C06", 0x2E1FF63, "84", "85", "je->jne after the 32-byte comparison"),
    ("C07", 0x2E1FF50, "d9", "d8", "pcmpeqb second half against first half"),
    ("C08", 0x2E1FEA9, "74", "75", "tree equality exit inverted"),
    ("C09", 0x24C5FC6, "47", "42", "ring binary search cmova->cmovb"),
    ("C10", 0x2E1FEF2, "83", "82", "ring found-index bound jae->jb"),
]


def control_table(img, base_record, base_process):
    rows = []
    for ident, va, old, new, label in CONTROLS:
        got = bytes(img.blob[img.offset(va):img.offset(va) + len(old) // 2]).hex()
        require(got == old, f"{ident}: original bytes at {va:#x} are {got}")
        patches = {va + i: b for i, b in enumerate(bytes.fromhex(new))}
        changed = []
        for base, table in ((base_record, record_table(img, patches)), (base_process, process_table(img, patches))):
            for a, b in zip(base, table):
                if a != b:
                    changed.append(a[0])
        require(changed, f"{ident}: mutation not detected")
        rows.append((ident, f"{va:#x}", old, new, label, str(len(changed)), ",".join(changed)))
    return rows


# ---------------------------------------------------------------- output

FILES = {
    "facts.tsv": ("kind", "a", "b", "c", "d"),
    "record.tsv": ("id", "cache", "rows", "key", "hash", "outcome", "existing"),
    "process.tsv": ("id", "highest_round", "highest_hash", "highest_sigs", "qc_round", "qc_hash", "qc_sigs",
                    "cache_rows", "advance_al", "replaced", "effects", "return_al"),
    "controls.tsv": ("id", "va", "original", "patched", "mutation", "changed_vectors", "vector_ids"),
}


def render(header, rows):
    return "\n".join("\t".join(r) for r in [header, *rows]) + "\n"


def derive(img):
    """Return {file name: text} for every retained table, re-derived from the target."""
    record = record_table(img)
    process = process_table(img)
    for row in record:
        require(not row[5].startswith("halt"), f"{row[0]} halted: {row[5]}")
    for row in process:
        require(row[9] != "halt", f"{row[0]} halted: {row[10]}")
    tables = {
        "facts.tsv": static_facts(img),
        "record.tsv": record,
        "process.tsv": process,
        "controls.tsv": control_table(img, record, process),
    }
    return {name: render(FILES[name], rows) for name, rows in tables.items()}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true", help="regenerate the retained TSV files")
    args = ap.parse_args()
    texts = derive(x.load_image())
    status = 0
    for name, text in texts.items():
        path = HERE / name
        if args.write:
            path.write_text(text, encoding="utf-8")
        elif not path.exists() or path.read_text(encoding="utf-8") != text:
            print(f"MISMATCH {name}")
            status = 1
    outcomes = {}
    for line in texts["record.tsv"].splitlines()[1:]:
        outcome = line.split("\t")[5]
        outcomes[outcome] = outcomes.get(outcome, 0) + 1
    print(f"record vectors {sum(outcomes.values())} {sorted(outcomes.items())}; process vectors "
          f"{len(texts['process.tsv'].splitlines()) - 1}; controls "
          f"{len(texts['controls.tsv'].splitlines()) - 1} detected")
    print("OK" if status == 0 else "FAILED")
    return status


if __name__ == "__main__":
    sys.exit(main())
