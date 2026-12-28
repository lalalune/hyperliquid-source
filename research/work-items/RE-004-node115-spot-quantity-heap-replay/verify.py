#!/usr/bin/env python3
"""RE-004 #3908: replay the #115 side-two queue push 0x24b96e0 from its entry.

Reads the pinned ELF as data and interprets it with tools/x86_115.py; the captured binary is
never executed. 0x24b96e0 runs from its entry. The grow helper 0x43bbc60 behind slot 0x64e5c18
runs from its own bytes. Only its allocation call 0x43bd550 (which returns a fresh buffer
holding a copy of the old rows) and the libc memcmp import (standard semantics) are stubbed.

Each result is compared with an independent Python reading and written as vectors that
src/node115-spot-scalar-conversions/tests/heap_vectors.rs replays through enqueue_side_two.
Byte patches and spec mutants are negative controls: each must change at least one vector.
"""
import argparse
import hashlib
import json
from pathlib import Path
import random
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TSV = ROOT / "src/node115-spot-scalar-conversions/tests/heap_vectors.tsv"
RECORDS = HERE / "records.json"

FN, GROW, FINISH = 0x24b96e0, 0x43bbc60, 0x43bd550
GROW_SLOT, MEMCMP_SLOT, MEMCMP = 0x64e5c18, 0x64dfb50, 0x7EC0000000
FDE = {FN: 0x24b989e, GROW: 0x43bbcc4}
ANCHORS = [
    (0x24b96f4, "4c8b6710"),  # mov r12,[rdi+0x10] | len
    (0x24b96f8, "4c3b27"),  # cmp r12,[rdi] | len == cap
    (0x24b9700, "ff1512c50204"),  # call [0x64e5c18] | grow by one
    (0x24b970a, "4a8d0ce500000000"),  # lea rcx,[8*r12]
    (0x24b9712, "488d0c89"),  # lea rcx,[rcx+4*rcx] | 40-byte rows
    (0x24b9736, "48894310"),  # mov [rbx+0x10],rax | len + 1
    (0x24b9790, "4d8d7c24ff"),  # lea r15,[r12-1]
    (0x24b9795, "49d1ef"),  # shr r15 | parent = (pos - 1) / 2
    (0x24b979c, "418b4cc608"),  # mov ecx,[r14+8*rax+8] | parent date word
    (0x24b97a5, "39e9"),  # cmp ecx,ebp
    (0x24b97a7, "0f9cc1"),  # setl cl | signed
    (0x24b97aa, "0f9fc0"),  # setg al
    (0x24b97af, "8b4b0c"),  # mov ecx,[rbx+0xc] | seconds
    (0x24b97b5, "0f97c0"),  # seta al | unsigned
    (0x24b97b8, "1c00"),  # sbb al,0
    (0x24b97c5, "0f8ea0000000"),  # jle 0x24b986b | stop unless the parent is greater
    (0x24b9814, "394310"),  # cmp [rbx+0x10],eax | nanoseconds
    (0x24b9817, "0f97c0"),  # seta al
    (0x24b9820, "488d7b14"),  # lea rdi,[rbx+0x14] | parent account
    (0x24b9824, "ba14000000"),  # mov edx,0x14 | twenty bytes
    (0x24b9829, "488d74243c"),  # lea rsi,[rsp+0x3c] | new entry account
    (0x24b982e, "ff151c630204"),  # call [0x64dfb50] | memcmp
    (0x24b9851, "483903"),  # cmp [rbx],rax | key
    (0x24b9854, "0f97c0"),  # seta al | unsigned
    (0x43bbc6d, "488d0436"),  # lea rax,[rsi+rsi] | twice the capacity
    (0x43bbc71, "4883f805"),  # cmp rax,5
    (0x43bbc75, "41be04000000"),  # mov r14d,4 | at least four rows
    (0x43bbc86, "41b808000000"),  # mov r8d,8 | alignment
    (0x43bbc8c, "41b928000000"),  # mov r9d,0x28 | row size
    (0x43bbc95, "e8b6180000"),  # call 0x43bd550
]
PATCHES = {
    "date setl/setg -> setb/seta": {0x24b97a8: 0x92, 0x24b97ab: 0x97},
    "seconds seta -> setb": {0x24b97b6: 0x92},
    "nanoseconds seta -> setb": {0x24b9818: 0x92},
    "memcmp length 20 -> 19": {0x24b9825: 0x13},
    "key seta -> setb": {0x24b9855: 0x92},
    "minimum capacity 4 -> 5": {0x43bbc77: 0x05},
}
UNREACHED = [(0x24b97f4, 0x24b9800), (0x24b9806, 0x24b9810), (0x43bbcb4, 0x43bbcc4)]

# Pools: every row is a combination, so a vector stores five digits per row.
DATES = [0x80000000, 0xFFFFFFFE, 0xFFFFFFFF, 0, 1, 0x7FFFFFFF]
WORDS = [0, 1, 999999999, 0x80000000, 0xFFFFFFFF]
ACCOUNTS = [bytes(20), bytes(19) + b"\x01", b"\x80" + bytes(19), b"\x7f" + b"\xff" * 19]
KEYS = [0, 1, 1 << 63, (1 << 64) - 1]
H = x.HEAP_BASE
OWNER, ENTRY, BUF, GROWN = H, H + 0x40, H + 0x100, H + 0x1000
DANGLING = 8
USED = 0x4000


def require(condition, message):
    if not condition:
        raise SystemExit("verify: " + message)


def blob_at(image, va, size):
    off = image.offset(va)
    return bytes(image.blob[off:off + size])


def row(code):
    d, s, f, a, k = (int(c) for c in code)
    return KEYS[k].to_bytes(8, "little") + struct.pack("<III", DATES[d], WORDS[s], WORDS[f]) + ACCOUNTS[a]


ROWS = {row(c): c for c in ("%d%d%d%d%d" % t for t in
                            ((d, s, f, a, k) for d in range(6) for s in range(5) for f in range(5)
                             for a in range(4) for k in range(4)))}


def priority(raw, mut=frozenset()):
    date, secs, frac = struct.unpack("<III", raw[8:20])
    if "unsigned_date" not in mut and date >> 31:
        date -= 1 << 32
    account = b"" if "no_account" in mut else raw[20:40]
    key = int.from_bytes(raw[:8], "little")
    return (date, secs, frac, key, account) if "key_first" in mut else (date, secs, frac, account, key)


def push(rows, entry, mut=frozenset()):
    rows = rows + [entry]
    pos = len(rows) - 1
    while pos:
        parent = pos // 2 if "parent_half" in mut else (pos - 1) // 2
        stop = priority(rows[parent], mut) >= priority(entry, mut) if "max_heap" in mut else \
            priority(rows[parent], mut) <= priority(entry, mut)
        if stop:
            break
        rows[pos] = rows[parent]
        pos = parent
    rows[pos] = entry
    return rows


def spec(case, mut=frozenset()):
    rows = [row(c) for c in case["heap"]]
    n, cap = len(rows), case["cap"]
    grown = n == cap
    new_cap = max(2 * cap, 4) if grown else cap
    return push(rows, row(case["entry"]), mut), new_cap, grown


def make_case(rng, index):
    small = rng.random() < 0.6
    n = rng.randint(0, 6) if small else rng.randint(7, 40)
    pick = lambda: "%d%d%d%d%d" % (rng.randrange(6) if rng.random() < 0.5 else rng.choice([2, 3]),  # noqa: E731
                                    rng.randrange(5), rng.randrange(5), rng.randrange(4), rng.randrange(4))
    narrow = rng.random() < 0.5  # few distinct dates and times, so ties reach the account and key
    draw = (lambda: "3" + rng.choice("01") + rng.choice("01") + "%d%d" % (rng.randrange(4), rng.randrange(4))) \
        if narrow else pick
    rows = [draw() for _ in range(n)]
    ordered = index % 4 != 3  # one case in four leaves the rows unordered
    if ordered:
        heap = []
        for code in rows:
            heap = push(heap, row(code))
        rows = [ROWS[r] for r in heap]
    entry = draw() if rng.random() < 0.85 else (rng.choice(rows) if rows else draw())
    cap = n + rng.choice([0, 0, 1, 3])
    return {"heap": rows, "entry": entry, "cap": cap, "ordered": ordered}


def machine(image, patches=None):
    m = x.Machine(image, patches)
    m.memory.statics[GROW_SLOT] = GROW
    m.memory.statics[MEMCMP_SLOT] = MEMCMP
    m.real = frozenset([GROW])
    return m


def interpret(m, case, strict=True):
    mem = m.memory
    mem.reset(USED)
    n, cap = len(case["heap"]), case["cap"]
    ptr = BUF if cap else DANGLING
    for i, code in enumerate(case["heap"]):
        mem.put_bytes(BUF + 40 * i, row(code))
    for k, word in enumerate((cap, ptr, n)):
        mem.write(OWNER + 8 * k, 8, word)
    mem.put_bytes(ENTRY, row(case["entry"]))
    log = []

    def finish(mm):
        r = mm.regs
        if strict:
            require((r[x.RSI], r[x.RDX], r[x.R8], r[x.R9]) == (cap, ptr, 8, 40), "allocation arguments")
        if cap:
            mem.put_bytes(GROWN, mem.bytes_at(ptr, 40 * cap))
        mem.write(r[x.RDI], 8, 0)
        mem.write(r[x.RDI] + 8, 8, GROWN)
        log.append(("grow", r[x.RCX]))

    def memcmp(mm):
        r = mm.regs
        count = r[x.RDX]
        a, b = mem.bytes_at(r[x.RDI], count), mem.bytes_at(r[x.RSI], count)
        if strict:
            require(count == 20 and r[x.RSI] == r[x.RSP] + 0x3c and (r[x.RDI] - 0x14 - mem.read(OWNER + 8, 8)) % 40 == 0,
                    "memcmp arguments")
        diff = next((p - q for p, q in zip(a, b) if p != q), 0)
        mm.regs[x.RAX] = diff & 0xFFFFFFFF
        log.append(("memcmp", count))

    m.calls = {FINISH: finish}
    m.slots = {MEMCMP: memcmp}
    m.run(FN, {x.RDI: OWNER, x.RSI: ENTRY})
    new_cap, new_ptr, length = (mem.read(OWNER + 8 * k, 8) for k in range(3))
    grown = [c for kind, c in log if kind == "grow"]
    if strict:
        require(length == n + 1 and len(grown) <= 1, "length and one grow at most")
        require(new_ptr == (GROWN if grown else ptr) and (not grown or new_cap == grown[0]), "buffer after the call")
    rows = [mem.bytes_at(new_ptr + 40 * i, 40) for i in range(length)]
    return rows, new_cap, bool(grown)


def static_checks(image):
    facts = {}
    for start, end in FDE.items():
        require(image.exact_fde(start) == (start, end), "FDE %#x" % start)
    facts["fde"] = {hex(s): [hex(e), e - s, hashlib.sha256(blob_at(image, s, e - s)).hexdigest()]
                    for s, e in FDE.items()}
    require(image.relative().get(GROW_SLOT) == GROW, "grow slot")
    dynsym, dynstr = image.named[".dynsym"], image.named[".dynstr"]
    rows = [(kind, sym) for at, kind, _, sym in image.relocations() if at == MEMCMP_SLOT]
    require(len(rows) == 1 and rows[0][0] == 6, "memcmp GLOB_DAT")
    name_at = struct.unpack_from("<I", image.blob, dynsym["offset"] + 24 * rows[0][1])[0]
    start = dynstr["offset"] + name_at
    require(bytes(image.blob[start:image.blob.index(b"\0", start)]) == b"memcmp", "memcmp symbol")
    facts["slots"] = {hex(GROW_SLOT): hex(GROW), hex(MEMCMP_SLOT): "R_X86_64_GLOB_DAT memcmp"}
    for va, want in ANCHORS:
        require(blob_at(image, va, len(want) // 2).hex() == want, "anchor %#x" % va)
    facts["anchors"] = len(ANCHORS)
    return facts


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cases", type=int, default=2048)
    parser.add_argument("--seed", type=int, default=3908)
    parser.add_argument("--check", action="store_true", help="compare with the committed vectors and records")
    args = parser.parse_args()
    image = x.load_image()
    require(hashlib.sha256(image.blob).hexdigest() == TARGET, "target digest")
    facts = static_checks(image)
    rng = random.Random(args.seed)
    cases = [make_case(rng, i) for i in range(args.cases)]
    m = machine(image)
    native, lines = [], []
    stats = {"grown": 0, "unordered": 0, "moved": 0, "to_root": 0, "memcmp_cases": 0, "key_cases": 0}
    for case in cases:
        got = interpret(m, case)
        want = spec(case)
        require(got == want, "case %r: native differs from the reading" % case)
        native.append(got)
        rows, new_cap, grown = got
        codes = [ROWS.get(r) for r in rows]
        require(None not in codes, "rows stay pool combinations")
        stats["grown"] += grown
        stats["unordered"] += not case["ordered"]
        lines.append("\t".join([str(case["cap"]), "".join(case["heap"]) or "-", case["entry"], str(int(grown)),
                                str(new_cap), "".join(codes)]))
    # Path statistics from the reading: final position, and comparisons decided by the account or key.
    for case in cases:
        rows, entry = [row(c) for c in case["heap"]], row(case["entry"])
        pos, account, key = len(rows), False, False
        while pos:
            parent = (pos - 1) // 2
            a, b = priority(rows[parent]), priority(entry)
            account |= a[:3] == b[:3]
            key |= a[:4] == b[:4]
            if a <= b:
                break
            pos = parent
        stats["moved"] += pos < len(rows)
        stats["to_root"] += pos == 0 and len(rows) > 0
        stats["memcmp_cases"] += account
        stats["key_cases"] += key
    gaps = []
    for start, end in FDE.items():
        for r in x.decode_range(image, start, end):
            if r.va in m.seen:
                continue
            if gaps and gaps[-1][1] == r.va:
                gaps[-1][1] = r.next
            else:
                gaps.append([r.va, r.next])
    require(gaps == [[a, b] for a, b in UNREACHED], "uninterpreted %s" % [[hex(a), hex(b)] for a, b in gaps])
    rows_all = [r for s, e in FDE.items() for r in x.decode_range(image, s, e)]
    interpreted = {"instructions": [sum(r.va in m.seen for r in rows_all), len(rows_all)],
                   "bytes": [sum(r.size for r in rows_all if r.va in m.seen), sum(r.size for r in rows_all)],
                   "uninterpreted": [[hex(a), hex(b)] for a, b in gaps]}
    controls = {}
    for name, patch in PATCHES.items():
        pm = machine(image, patch)
        changed = errors = 0
        for i, case in enumerate(cases):
            try:
                changed += interpret(pm, case, strict=False) != native[i]
            except (Exception, SystemExit):  # noqa: BLE001
                errors += 1
        require(changed > 0, "patch %r changes no result" % name)
        controls["patch: " + name] = [changed, errors]
    for mut in ("unsigned_date", "no_account", "key_first", "max_heap", "parent_half"):
        changed = sum(spec(case, {mut}) != native[i] for i, case in enumerate(cases))
        require(changed > 0, "mutant %s changes nothing" % mut)
        controls["spec: " + mut] = changed
    header = ("# RE-004 #3908 vectors from machine replay of #115 0x24b96e0 from its entry (see research/work-items/"
              "RE-004-node115-spot-quantity-heap-replay).\n"
              "# A row is five digits d s f a k indexing these pools; its 40 bytes are key u64, date, seconds and\n"
              "# nanoseconds u32, then the 20-byte account.\n"
              "# dates %s\n# seconds and nanoseconds %s\n# accounts %s\n# keys %s\n"
              "cap\theap\tentry\tgrown\tcap_after\theap_after\n") % (
        ",".join("%08x" % d for d in DATES), ",".join("%08x" % w for w in WORDS),
        ",".join(a.hex() for a in ACCOUNTS), ",".join("%016x" % k for k in KEYS))
    text = header + "\n".join(lines) + "\n"
    records = {"target": TARGET, "seed": args.seed, "static": facts,
               "replay": {"cases": len(cases), "stats": stats, "interpreted": interpreted, "controls": controls,
                          "vectors_sha256": hashlib.sha256(text.encode()).hexdigest()}}
    out = json.dumps(records, indent=1, sort_keys=True) + "\n"
    if args.check:
        require(TSV.read_text(encoding="utf-8") == text, "vectors differ from the committed file")
        require(RECORDS.read_text(encoding="utf-8") == out, "records differ from the committed file")
        print("verify: committed vectors and records reproduced")
    else:
        TSV.write_text(text, encoding="utf-8")
        RECORDS.write_text(out, encoding="utf-8")
    print(json.dumps(records["replay"], indent=1, sort_keys=True))


if __name__ == "__main__":
    main()
