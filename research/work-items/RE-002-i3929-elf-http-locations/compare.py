"""Compare the compiler Location records reached through RIP-relative LEAs."""
import bisect
from collections import defaultdict, Counter
from hashlib import sha256
import lzma
from pathlib import Path
import struct
import sys

import capstone
import numpy as np

sys.path.insert(0, "tools")
import byte_progress as bp
import unwind_compare_115 as u

if not __debug__:
    raise RuntimeError("assertions required")
assert u.SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
t = u.load_target()
print("Linux AMD64 node #115", u.SHA256)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
starts = sorted(t.fdes)
base = b"/home/ubuntu/hl/code_Mainnet/z_vendor/"
library = sys.argv[2] == "library"
assert sys.argv[2] in ("http", "library")
prefix = tuple(base+k+b"/src/" for k in (b"http-0.2.12", b"h2", b"hyper", b"bytes", b"tokio")) + (b"z_forks/hyper-fork/src/",)
if library:
    base = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/"
    prefix = (base,)
audit = Path("research/work-items/RE-002-node115-data-objects/objects.tsv.xz")


def raw(sec, va, n):
    at = t._offset(sec, va)
    assert t._offset(sec, va+n-1) == at+n-1
    return t.data[at:at+n]


def body(f):
    return t.body(f, t.fdes[f]["end"]-f)


def collect():
    result = {}
    with lzma.open(audit, "rt") as rows:
        for row in rows:
            a, size, kind, compared, _ = row.split("\t")
            if (size, kind, compared) != ("24", "panic location", "0"):
                continue
            va = int(a, 16)
            b = raw(".data.rel.ro", va, 24)
            zero, length, line, column = struct.unpack("<QQII", b)
            ptr = int(t.slots[va], 16)
            path = raw(".rodata", ptr, length)
            if not path.startswith(prefix):
                continue
            assert zero == 0 and [j for j in range(24) if va+j in t.slots] == [0]
            result[va] = b, path
    return result


definitions = defaultdict(list)


def location(o, ref):
    ds, start = o.place(ref)
    if not ds:
        candidates = definitions.get((o.group, o.symbol(ref[1])), [])
        if len(candidates) != 1:
            return None
        o, ds = candidates[0]
    if start != -4 or len(o.section(ds)) != 24 or sorted(o.relocations(ds)) != [0]:
        return None
    return o, ds


def sources():
    root = Path(sys.argv[1])
    paths = sorted(root.glob("*/release/deps/hl_*probe-*.rcgu.o"))
    paths.append(root/"aux.o")
    paths.extend(sorted(root.glob("*/release/deps/hl_*probe-????????????????.o")))
    paths.append(root/"client/release/deps/hyper.o")
    for crate in ("h2", "tokio"):
        paths.extend(sorted(root.glob(f"stock/release/deps/{crate}-????????????????.o")))
    if library:
        paths.extend(sorted((root/"library").glob("*.o")))
    objects = []
    for path in paths:
        data = path.read_bytes()
        if data[:4] != b"\x7fELF":
            continue
        o = u.Object(data)
        o.name = path.name
        o.group = path.parent if o.name.endswith(".rcgu.o") else path
        objects.append(o)
        for pos, typ, sec, off, size in o.syms:
            if typ == 1 and sec and not off and size == 24 and o.text(pos):
                definitions[o.group, o.text(pos)].append((o, sec))
    for o in objects:
        for names, s, x, n in o.functions():
            if x or len(o.section(s)) != n:
                continue
            for k, ref in sorted(o.relocations(s).items()):
                if ref[0] != 2:
                    continue
                record = location(o, ref)
                if not record:
                    continue
                obj, ds = record
                kind, j, add = obj.relocations(ds)[0]
                _, _, ps, off, _ = obj.syms[j]
                if kind != 1 or not ps:
                    continue
                b = obj.section(ds)
                length = struct.unpack_from("<Q", b, 8)[0]
                name = obj.section(ps)[off+add:off+add+length]
                if name.startswith(prefix):
                    assert off+add >= 0 and len(name) == length and b[:8] == bytes(8)
                    yield (b, name), (o, s, names[0], k)


def references():
    sec = t.secs[".text"]
    candidates = defaultdict(list)
    for p in range(0, sec["size"]-3, 1 << 20):
        n = min(1 << 20, sec["size"]-3-p)
        va = sec["address"]+p
        d = np.ndarray((n,), "<i4", t.data, sec["offset"]+p, (1,))
        points = d+np.arange(va+4, va+4+n)
        for j in np.flatnonzero((points >= min(records)) & (points <= max(records))):
            a = int(points[j])
            if a in records:
                ip = va+int(j)+4
                f = starts[bisect.bisect_right(starts, ip-4)-1]
                candidates[f].append((ip, a))
    for f, items in sorted(candidates.items()):
        code = body(f)
        ins = {i+n: (i, op, args) for i, n, op, args in md.disasm_lite(code, f)}
        for end, a in items:
            if end in ins:
                ip, op, args = ins[end]
                if op == "lea" and "[rip " in args:
                    yield a, f, ip, end-4-f


def code_match(o, s, f):
    fields = o.relocations(s)
    if any(rel[0] not in (2, 4, 9) for rel in fields.values()):
        return False
    return u.same_code(o.section(s), [(k, 4) for k in sorted(fields)], body(f))


def check_object(a, o, s, j):
    o, ds = location(o, o.relocations(s)[j])
    b = o.section(ds)
    kind, i, add = o.relocations(ds)[0]
    _, _, ps, pos, _ = o.syms[i]
    length = struct.unpack_from("<Q", b, 8)[0]
    path = o.section(ps)[pos+add:pos+add+length]
    got, text = records[a]
    slot = {a+j: dynamic[a+j] for j in range(24) if a+j in dynamic}
    ptr = int(t.slots[a], 16)
    rel = dict(offset=0, kind=8, addend=ptr)
    assert kind == 1 and path == text and path != raw(".rodata", ptr+1, length)
    result = bp.compare_data(b, got, [rel], slot, a)
    assert result["raw_equal"] and result["relocation_qualified"]
    bad = got[:16]+bytes([got[16] ^ 1])+got[17:]
    assert not bp.compare_data(b, bad, [rel], slot, a)["relocation_qualified"]
    for candidate, refs in ((got[:-1], [rel]), (got, []), (got, [dict(rel, addend=ptr+1)])):
        try:
            bp.compare_data(b, candidate, refs, slot, a)
        except ValueError:
            continue
        raise AssertionError("corrupt record accepted")
    return result


assert sha256(audit.read_bytes()).hexdigest() == "c54a35311bb02f2216852af463835d4f17c5f443daac8d6954b18e4aa8e0ef8b"
sec = t.secs[".rela.dyn"]
dynamic = {}
for address, info, add in struct.iter_unpack("<QQq", raw(".rela.dyn", sec["address"], sec["size"])):
    assert address not in dynamic
    dynamic[address] = (info, add)
records = collect()
assert len(records) == (554 if library else 1572)
source = defaultdict(list)
for value, info in sources():
    source[value].append(info)
uses = defaultdict(list)
for a, f, ip, k in references():
    uses[f].append((a, ip, k))
assert {a for refs in uses.values() for a, _, _ in refs} == records.keys()

# Require one compiled caller to explain all in-scope references in its FDE.
aligned = {}
witness = {}
for f, refs in sorted(uses.items()):
    a, _, k = refs[0]
    for o, s, name, j in source.get(records[a], []):
        if f in (0x175c220, 0x2e2ade0) and not name.endswith("17h9b195df4c1d2a584E"):
            # The sibling http-read replay distinguishes the two parse bodies by +361.
            continue
        if k != j or not code_match(o, s, f):
            continue
        if all((o, s, name, off) in source.get(records[v], []) for v, _, off in refs):
            aligned[f] = o, s, name
            for v, _, off in refs:
                witness.setdefault(v, (o, s, name, off))
            break
    frame = t.fdes[f]
    print("F", hex(f), hex(frame["end"]), hex(frame["fde"]),
          " ".join(f"{v:x}@{ip:x}+{off}" for v, ip, off in refs))
    if f in aligned:
        code = o.section(s)
        fields = sorted(o.relocations(s))
        assert len({i for r in fields for i in range(r, r+4)}) == 4*len(fields)
        assert not u.same_code(code, [(r, 4) for r in fields], body(f)[:-1])
        for v, ip, off in refs:
            holder, ds = location(o, o.relocations(s)[off])
            if holder != o:
                print("X", hex(v), off, o.symbol(o.relocations(s)[off][1]), holder.name, ds)
        print("C", o.name, s, sha256(code).hexdigest(), name,
              u.cause(o.frame(s, 0), t.frame(f)), ",".join(map(str, fields)))

summary = defaultdict(Counter)
results = []
templates = {}
for a, value in sorted(records.items()):
    b, path = value
    ptr = int(t.slots[a], 16)
    crate = path.removeprefix(base).split(b"/")[0].decode()
    tag = "caller" if a in witness else "object" if value in source else "open"
    summary[crate][tag] += 1
    if value not in templates:
        number = len(templates)
        templates[value] = number
        print("T", number, path.decode(), b.hex(), *struct.unpack_from("<II", b, 16))
        if value in source:
            obj, section, symbol, off = source[value][0]
            holder, ds = location(obj, obj.relocations(section)[off])
            print("S", obj.name, section, off, holder.name if holder != obj else "-", ds,
                  holder.relocations(ds)[0][2], symbol)
    print("D", hex(a), hex(ptr), templates[value], tag)
    if tag != "open":
        obj, section, _, off = witness.get(a, source[value][0])
        results.append(check_object(a, obj, section, off))

for crate, counts in sorted(summary.items()):
    print(crate, dict(sorted(counts.items())))
print("templates", len(templates), len(templates.keys() & source.keys()))
print("callers", len(uses), sum(map(len, uses.values())), len(aligned), len(witness),
      sum(len(body(f)) for f in aligned))
print("objects", bp.summarize(results))
if library:
    assert len(results) == 554 and len(templates) == 138
    assert (len(uses), len(aligned), len(witness)) == (3279, 16, 19)
    sys.exit()
assert len(results) == 1540
assert (len(uses), len(aligned), len(witness)) == (965, 151, 297)
# A complete code match can still select a different Location. Keep all
# same-path, same-column alternatives for the missing templates as controls.
by_column = defaultdict(list)
for (b, path), refs in source.items():
    line, col = struct.unpack_from("<II", b, 16)
    for o, s, name, j in refs:
        by_column[path, col, j].append((line, o, s, name))
held = set()
for f, refs in sorted(uses.items()):
    for a, ip, k in refs:
        b, path = records[a]
        if (b, path) in source:
            continue
        assert path.startswith(b"z_forks/hyper-fork/src/")
        line, col = struct.unpack_from("<II", b, 16)
        for other, o, s, name in by_column[path, col, k]:
            if code_match(o, s, f):
                assert other != line
                print("H", hex(a), hex(f), k, line, other, col, name)
                held.add(a)
print("wrong-line objects", len(held))
assert len(held) == 10
assert len(templates) == 780 and len(templates.keys() & source.keys()) == 766
