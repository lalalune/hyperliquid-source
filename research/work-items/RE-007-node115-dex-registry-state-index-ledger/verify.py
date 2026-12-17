#!/usr/bin/env python3
"""Which open functions with only registry panic locations index the exchange state, and who calls them.

verify.py            derive again and compare with ledger.json
verify.py --write    replace ledger.json
"""
import hashlib, json, re, struct, sys
from bisect import bisect_right
from collections import defaultdict
from pathlib import Path

import capstone
from capstone import x86

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "tools/byte_progress.py").is_file())
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress, fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE = (ROOT / "artifacts/node/115/hl-node").read_bytes()
SITES = (0x6483e08, 0x6483e20, 0x648b978, 0x648b990, 0x648b9a8)
# Pointer and length of the two registry vectors inside each state type.
LAYOUT = {"St": (0x7c8, 0x7d0, 0x3ac8, 0x3ad0), "St2": (0x1338, 0x1340, 0x4638, 0x4640)}
LENGTH = {"St": (0x7d0, 0x3ad0), "St2": (0x1340, 0x4640)}
MEM, IMM, REG = x86.X86_OP_MEM, x86.X86_OP_IMM, x86.X86_OP_REG
FRAME = (x86.X86_REG_RIP, x86.X86_REG_RSP, x86.X86_REG_RBP)
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CS.detail = True


def sections():
    off, = struct.unpack_from("<Q", NODE, 40)
    size, count, names = struct.unpack_from("<HHH", NODE, 58)
    rows = [struct.unpack_from("<IIQQQQIIQQ", NODE, off + size * i) for i in range(count)]
    table = rows[names][4]
    return {NODE[table + r[0]:NODE.index(bytes(1), table + r[0])].decode(): r for r in rows}


SEC = sections()


def at(name, va):
    r = SEC[name]
    return va - r[3] + r[4] if r[3] <= va < r[3] + r[5] else None


def offset(va):
    return next((o for o in (at(n, va) for n in (".text", ".rodata", ".data.rel.ro", ".got")) if o is not None), None)


def relative():
    r = SEC[".rela.dyn"]
    return {va: val for va, info, val in struct.iter_unpack("<QQq", NODE[r[4]:r[4] + r[5]]) if info in (8,)}


REL = relative()
FDES = sorted((r["start"], r["end"]) for r in fde_extents.eh_frame_records(NODE)[1])
STARTS = [f[0] for f in FDES]
END = dict(FDES)


def inside(va):
    i = bisect_right(STARTS, va) - 1
    return STARTS[i] if i >= 0 and va < FDES[i][1] else None


def location(va):
    """Source path of a core::panic::Location record at va, if there is one."""
    path, o = REL.get(va), offset(va)
    if path is None or o is None or offset(path) is None:
        return None
    size, line, col = struct.unpack_from("<QII", NODE, o + 8)
    if 3 < size < 200 and 0 < line < 200000 and 0 < col < 500:
        text = NODE[offset(path):offset(path) + size]
        return text.decode("latin1") if text.endswith(b".rs") else None


def scan():
    """Direct and GOT calls between FDE starts, and the panic source files each function loads."""
    r = SEC[".text"]
    text, base = NODE[r[4]:r[4] + r[5]], r[3]
    callers, files = defaultdict(set), defaultdict(set)
    for m in re.finditer(rb"(?s)[\xe8\xe9](?=(....))", text):
        d = base + m.start() + 5 + struct.unpack("<i", m[1])[0]
        if d in END:
            callers[d].add(inside(base + m.start()))
    for m in re.finditer(rb"(?s)\xff[\x15\x25](?=(....))", text):
        d = REL.get(base + m.start() + 6 + struct.unpack("<i", m[1])[0])
        if d in END:
            callers[d].add(inside(base + m.start()))
    for m in re.finditer(rb"(?s)[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d](?=(....))", text):
        d = base + m.start() + 7 + struct.unpack("<i", m[1])[0]
        name = location(d) if d in REL else None
        if name:
            files[inside(base + m.start())].add((d, name))
    return callers, files


def first_party(name):
    return not (name.startswith(("/", "library/")) or "/rustc/" in name or "registry/src" in name)


def state_loads(start):
    """(address, offset) of every read through a general register at a registry vector offset of either state."""
    out = []
    every = LAYOUT["St"] + LAYOUT["St2"]
    for i in CS.disasm(NODE[offset(start):offset(start) + END[start] - start], start):
        for o in i.operands:
            if o.type in (MEM,) and o.mem.base not in FRAME and o.mem.disp in every:
                out.append((i.address, o.mem.disp))
    return out


def derive():
    assert hashlib.sha256(NODE).hexdigest() in (SHA,)
    callers, files = scan()
    reg = {w["start"]: w for w in byte_progress.load_registry(ROOT)["windows"] if w["target"] in ("node115",)}
    closure = sorted(s for s, f in files.items() if s and any(d in SITES for d, _ in f))
    names = lambda s: sorted({n for _, n in files[s] if first_party(n)})
    rows = []
    for s in closure:
        if any("dex_registry" not in n for n in names(s)):
            continue
        loads = state_loads(s)
        seen = {d for _, d in loads}
        kinds = [k for k in LAYOUT if seen & set(LENGTH[k])]
        rows.append(dict(start=s, end=END[s], state=kinds, loads=[[a, d] for a, d in loads],
                         sites=sorted(d for d, _ in files[s] if d in SITES),
                         callers=[dict(start=c, files=[n for n in names(c) if "dex_registry" not in n])
                                  for c in sorted(callers[s] - {None, s})]))
    return dict(target_sha256=SHA, closure=closure, rows=rows), reg


def chance(closure):
    """How often unrelated functions of similar size read through one of these offsets."""
    closure = set(closure)
    pool = [s for s, e in FDES if 400 < e - s < 9100 and s not in closure]
    picked = pool[::len(pool) // 3000][:3000]
    hits = 0
    for s in picked:
        seen = {d for _, d in state_loads(s)}
        hits += any(seen & set(v) for v in LENGTH.values())
    return hits, len(picked)


def precompiles():
    """Read-precompile table, 32 bytes per entry: 20-byte big-endian address, 4 bytes padding, function pointer."""
    out = {}
    for slot in range(0x646e4f8, 0x646e778, 32):
        out[REL[slot]] = int.from_bytes(NODE[offset(slot) - 8:offset(slot) - 4], "big")
    return out


def report(doc, reg):
    rows = doc["rows"]
    kept = [r for r in rows if r["start"] not in reg]
    print(len(doc["closure"]), "functions load a registry panic location;", len(rows), "load no other first-party location")
    print(len(kept), "of those have no registered window,", sum(r["end"] - r["start"] for r in kept), "bytes")
    for k in ("St", "St2", None):
        part = [r for r in kept if (r["state"] or [None])[0] in (k,)]
        print(" ", k or "neither", len(part), "functions", sum(r["end"] - r["start"] for r in part), "bytes")
    assert not [r for r in rows if len(r["state"]) > 1]
    print("functions that mix both layouts: 0 of", len(rows))
    for r in kept:
        if not r["state"]:
            print("  open question %#x" % r["start"], r["end"] - r["start"], "bytes,", len(r["callers"]), "direct callers")
    table = precompiles()
    assert sorted(table.values()) == list(range(0x800, 0x814))
    for f in (0x38e06a0, 0x38e2e10):
        print("  %#x is HyperEVM read precompile %#06x" % (f, table[f]))
    callers, files = scan()
    names = lambda s: sorted(set(n.split("src/")[-1] for _, n in files[s] if first_party(n)))
    owner = lambda s: reg.get(s, dict()).get("component", "-")
    for f in (0x22b40c0, 0x5ace710, 0x5acf840, 0x2c425d0, 0x2c44900, 0x55a6f90, 0x2bc0050):
        for c in sorted(callers[f] - set([None, f])):
            up = sorted(callers[c] - set([None, c]))
            print("  %#x <- %#x" % (f, c), owner(c), names(c),
                  "<-", [("%#x" % u, owner(u), names(u)[:3]) for u in up])
    alone = [r for r in kept if r["callers"] and all(reg.get(c["start"], {}).get("component") in ("dex-registry",)
                                                    for c in r["callers"])]
    print("open functions called only from dex-registry windows:", len(alone))


if __name__ in ("__main__",):
    doc, reg = derive()
    saved = HERE / "ledger.json"
    if "--write" in sys.argv:
        saved.write_text(json.dumps(doc, separators=(",", ":")) + chr(10))
    assert json.loads(saved.read_text()) == doc
    report(doc, reg)
    hits, size = chance(doc["closure"])
    assert hits * 100 < size
    print("control:", hits, "of", size, "functions outside the list read a vector length offset of either state")
