"""Compare compiler vtables, including the formatter that references its own table."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
import lzma
from pathlib import Path
import struct
import sys

import capstone
from capstone.x86 import X86_REG_RIP

sys.path.insert(0, "tools")
import byte_progress as bp
import unwind_compare_115 as u
from vaults_registry_i3925 import load, upsert_windows

if not __debug__:
    raise RuntimeError("assertions required")
assert u.SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
t = u.load_target()
print("Linux AMD64 node #115", u.SHA256)
bylen = defaultdict(list)
for f, r in t.fdes.items():
    bylen[r["end"]-f].append(f)
dyn = {}
sec = t.secs[".rela.dyn"]
for addr, info, add in struct.iter_unpack("<QQq", t.data[sec["offset"]:sec["offset"]+sec["size"]]):
    assert addr not in dyn
    dyn[addr] = info, add
symbols = [name for name, _, _ in t._symtab(".dynsym", ".dynstr")]
sec = t.secs[".rela.plt"]
plt = {addr: (info, add) for addr, info, add in struct.iter_unpack(
    "<QQq", t.data[sec["offset"]:sec["offset"]+sec["size"]])}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def body(f):
    return t.body(f, t.fdes[f]["end"]-f)


def same(o, s, f):
    return (f in t.fdes and all(r in (2, 4, 9) for r, _, _ in o.relocations(s).values())
            and u.same_code(o.section(s), [(k, 4) for k in sorted(o.relocations(s))], body(f)))


def objects(root):
    for path in sorted(root.glob("*/release/deps/hl_*probe-*.rcgu.o")):
        b = path.read_bytes()
        if b[:4] == b"\x7fELF":
            o = u.Object(b)
            o.name, o.group = path.name, path.parent
            yield o


def resolve(o, i):
    _, _, s, x, _ = o.syms[i]
    if s:
        return (o, s) if x == 0 else None
    refs = index.get((o.group, o.symbol(i)), [])
    if len(refs) == 1:
        return refs[0]
    return None


def table(o, s, a):
    n = sizes[a]
    if len(o.section(s)) != n:
        return False
    off = t._offset(".data.rel.ro", a)
    if o.section(s) != t.data[off:off+n]:
        return False
    rs = o.relocations(s)
    if sorted(rs) != [j for j in range(n) if a+j in dyn]:
        return False
    for j, (kind, i, add) in rs.items():
        r, f = dyn[a+j]
        method = resolve(o, i)
        if (kind, add, r) != (1, 0, 8) or not method or not same(*method, f):
            return False
    return bool(rs)


def find():
    for o in obs:
        for names, s, x, n in o.functions():
            if x or n != len(o.section(s)) or n < 12:
                continue
            for j, (r, i, add) in sorted(o.relocations(s).items()):
                if r != 2 or add != -4:
                    continue
                ref = resolve(o, i)
                if not ref or len(ref[0].section(ref[1])) < 24 or not ref[0].relocations(ref[1]):
                    continue
                for f in bylen[n]:
                    v = f+j+4+struct.unpack_from("<i", body(f), j)[0]
                    if v in sizes and same(o, s, f) and table(*ref, v):
                        yield v, f, j, names[0], o, s, ref


def describe(o, s, f):
    src, dst = o.section(s), body(f)
    assert same(o, s, f)
    fields = sorted(o.relocations(s).items())
    masks = [(k, 4) for k, _ in fields]
    assert all(0 < k <= len(dst)-4 for k, _ in fields)
    assert len({j for k, _ in fields for j in range(k, k+4)}) == 4*len(fields)
    operands = set()
    for ins in md.disasm(dst, f):
        if ins.disp_offset and ins.disp_offset+4 <= ins.size and any(op.type == capstone.x86.X86_OP_MEM and
                                      op.mem.base == X86_REG_RIP for op in ins.operands):
            operands.add(ins.address-f+ins.disp_offset)
        if ins.imm_size == 4 and (ins.group(capstone.CS_GRP_JUMP) or ins.group(capstone.CS_GRP_CALL)):
            operands.add(ins.address-f+ins.imm_offset)
    assert all(k in operands for k, _ in fields), (hex(f), set(dict(fields))-operands)
    assert not u.same_code(src, masks, dst[:-1])
    assert not u.same_code(src, masks, bytes([dst[0] ^ 1])+dst[1:])
    frame = u.cause(o.frame(s, 0), t.frame(f))
    print("code", hex(f), hex(t.fdes[f]["end"]), hex(t.fdes[f]["fde"]), frame, o.name, s,
          sha256(src).hexdigest(), sha256(dst).hexdigest(), sum(x == y for x, y in zip(src, dst)),
          ",".join(f"{k}/{r}/{add}" for k, (r, _, add) in fields))
    return frame


def method_edges(o, s, f, record=True, explain=False):
    failures = 0
    for k, (kind, i, add) in sorted(o.relocations(s).items()):
        d = f+k-add+struct.unpack_from("<i", body(f), k)[0]
        got = dyn.get(d) if kind == 9 else None
        target = got[1] if got and got[0] == 8 else d
        verdict = "other"
        if got and got[0] & 0xffffffff == 6:
            assert got[1] == 0 and symbols[got[0] >> 32] == o.symbol(i)
            verdict = "GLOB_DAT"
        elif kind == 4 and target == 0x63f0a50:
            off = t._offset(".plt", target)
            assert t.data[off:off+2] == b"\xff\x25"
            target += 6+struct.unpack_from("<i", t.data, off+2)[0]
            info, reloc_addend = plt[target]
            assert info & 0xffffffff == 7 and reloc_addend == 0
            assert symbols[info >> 32] == o.symbol(i) == "_Unwind_Resume"
            verdict = "JUMP_SLOT"
        elif target in t.fdes:
            pair = resolve(o, i)
            verdict = "external" if not pair else "match" if same(*pair, target) else "diff"
            if record and verdict == "external":
                assert (d, target, o.symbol(i)) == (0x64df4a0, 0x635de30, "_rjem_sdallocx")
            failures += verdict == "diff"
            if verdict == "diff" and (record or explain):
                print("miss", hex(f), k, hex(target), len(body(target)), len(pair[0].section(pair[1])))
        if record:
            print("edge", k, hex(d), hex(target), verdict, o.symbol(i))
            counts[verdict] += 1
    return failures


def misses(ref, v, explain=False):
    o, s = ref
    return sum(method_edges(*resolve(o, i), dyn[v+k][1], False, explain)
               for k, (_, i, _) in o.relocations(s).items())


audit = Path("research/work-items/RE-002-node115-data-objects/objects.tsv.xz")
assert sha256(audit.read_bytes()).hexdigest() == "c54a35311bb02f2216852af463835d4f17c5f443daac8d6954b18e4aa8e0ef8b"
prior = {0x63f8e40, 0x63f8ea0, 0x6409e40, 0x640d770, 0x645a210, 0x645d458, 0x64c65e8}
sizes = {}
with lzma.open(audit, "rt") as rows:
    for row in rows:
        a, n, kind, compared, owner = row.split("\t")
        if kind == "Rust vtable" and compared == "0" and int(a, 16) not in prior:
            sizes[int(a, 16)] = int(n)
mode, build = sys.argv[1:]
assert mode in ("--record", "--register", "--check")
obs = list(objects(Path(build)))
index = defaultdict(list)
for o in obs:
    for j, (_, typ, s, x, n) in enumerate(o.syms):
        if typ in (1, 2) and s and n and x == 0 and n == len(o.section(s)):
            index[o.group, o.symbol(j)].append((o, s))
matches = defaultdict(dict)
for v, f, j, name, o, s, ref in find():
    key = f, j
    best = matches[v].get(key)
    if best and best[-1] != ref and misses(best[-1], v) != misses(ref, v):
        print("alternative", hex(v), hex(f), j, best[-1][0].name, best[-1][1],
              misses(best[-1], v), ref[0].name, ref[1], misses(ref, v))
        for candidate in (best[-1], ref):
            misses(candidate, v, explain=True)
    if not best or misses(ref, v) < misses(best[-1], v):
        matches[v][key] = o, s, name, ref

counts = Counter()
compared = []
methods = set()
consumers = set()
for v, uses in sorted(matches.items()):
    for (f, j), (o, s, name, ref) in sorted(uses.items()):
        consumers.add(f)
        ins = next(i for i in md.disasm(body(f), f) if i.address <= f+j < i.address+i.size)
        assert ins.mnemonic == "lea" and ins.operands[1].mem.base == X86_REG_RIP
        assert ins.address+ins.disp_offset == f+j and ins.address+ins.size+ins.disp == v
        print("use", hex(v), hex(ins.address), ins.bytes.hex(), j, name)
        describe(o, s, f)
    o, s = min((info[-1] for info in uses.values()), key=lambda pair: misses(pair, v))
    src = o.section(s)
    off = t._offset(".data.rel.ro", v)
    dst = t.data[off:off+len(src)]
    print("table", hex(v), src.hex(), o.name, s)
    rels = []
    for k, (_, i, _) in sorted(o.relocations(s).items()):
        r, dest = dyn[v+k]
        rels.append(dict(offset=k, kind=r, addend=dest))
        h, hs = resolve(o, i)
        methods.add(dest)
        print("slot", k, hex(dest), o.symbol(i))
        assert describe(h, hs, dest) == "equal"
        method_edges(h, hs, dest)
        if (v, k) == (0x6432fd0, 40):
            assert dest == 0x25f7d60 and (dest, 9) in uses
            assert resolve(h, h.relocations(hs)[9][1]) == (o, s)
            assert dyn[0x64df6f0] == (8, 0x1680500)
            assert not same(h, hs, dyn[v+32][1])
    local = {v+k: dyn[v+k] for k in range(len(dst)) if v+k in dyn}
    result = bp.compare_data(src, dst, rels, local, v)
    assert result["raw_equal"] and result["relocation_qualified"]
    compared.append(result)
    damaged = dst[:8]+bytes([dst[8] ^ 1])+dst[9:]
    assert not bp.compare_data(src, damaged, rels, local, v)["relocation_qualified"]
    for bad in (rels[:-1], rels[:-1]+[dict(rels[-1], addend=rels[-1]["addend"]+1)]):
        try:
            bp.compare_data(src, dst, bad, local, v)
        except ValueError:
            continue
        raise AssertionError("invalid slot")
print("totals", len(sizes), len(consumers), sum(map(len, matches.values())), len(methods), counts)
stats = bp.summarize(compared)
print(stats)
assert (len(sizes), len(consumers), sum(map(len, matches.values())), len(methods)) == (5407, 39, 70, 42)
assert stats["relocation_qualified_windows"] == 41 and stats["bytes"] == 1336
assert stats["relocation_bytes"] == 376 and len(matches[0x64bd1d0]) == 4
assert counts == Counter(other=145, match=57, external=5, GLOB_DAT=6, JUMP_SLOT=3)

# The pointer graph can agree even when the erased type's identity does not.
insert = 0x2e88330
o, s, name, (holder, tab) = matches[0x645b940][insert, 128]
assert "Extensions6insert" in name
method, ms = resolve(holder, holder.relocations(tab)[24][1])
assert dyn[0x645b958] == (8, 0x2e86c10)
assert body(insert)[167:170] == bytes.fromhex("ff5218")
for obj, sec, f, k in ((o, s, insert, 116), (o, s, insert, 179), (method, ms, 0x2e86c10, 6)):
    kind, i, add = obj.relocations(sec)[k]
    assert (kind, add) == (2, -4)
    _, _, data_sec, start, _ = obj.syms[i]
    src = obj.section(data_sec)[start:start+16]
    va = f+k+4+struct.unpack_from("<i", body(f), k)[0]
    assert va == 0x453d40
    off = t._offset(".rodata", va)
    dst = t.data[off:off+16]
    print("TypeId", hex(f), k, hex(va), src.hex(), dst.hex())
    assert src.hex() == "4dcae775aa5d35b21d31d749ff74efd5" and src != dst

# These two ExtraInner tables already have full audit coverage.
for v, f, k, tag in [(0x645cf00, 0x2e8d500, 13, "ExtraEnvelope"),
                     (0x645cf28, 0x2e8eaa0, 36, "ExtraChain")]:
    assert dyn[v+32] == (8, f)
    assert body(f)[k-1] == 0xe8
    assert f+k+4+struct.unpack_from("<i", body(f), k)[0] == insert
    sizes[v] = 40
    ((obj, sc),) = [(obj, sc) for obj in obs if obj.group == o.group
                    for sc in obj.rela if obj.section_name(sc).startswith(".data.rel.ro")
                    and table(obj, sc, v)]
    print("ExtraInner", hex(v), obj.name, sc, obj.section(sc).hex())
    for offset, (_, i, _) in sorted(obj.relocations(sc).items()):
        co, cs = resolve(obj, i)
        member = dyn[v+offset][1]
        print("member", offset, hex(member), obj.symbol(i))
        assert [a for a in bylen[len(body(member))] if same(co, cs, a)] == [member]
        assert describe(co, cs, member) == "equal"
        if offset == 0:
            assert "ExtraChain$LT$hyper..client..connect..http..HttpInfo" in obj.symbol(i)
    i = obj.relocations(sc)[32][1]
    name = obj.symbol(i)
    co, cs = resolve(obj, i)
    assert tag in name and "ExtraInner" in name and "3set" in name
    kind, symbol, add = co.relocations(cs)[k]
    assert (kind, add) == (4, -4) and resolve(co, symbol) == (o, s)
    print("setter", hex(v), hex(f+k-1), body(f).hex(), name)
    if f == 0x2e8d500:
        assert list(co.relocations(cs)) == [k]
        blob = co.section(cs)
        assert blob[k:k+4] == bytes(4)
        row = dict(start=f, end=f+len(blob), fde=t.fdes[f]["fde"], symbol=name,
                   source_offset=0, source_body_sha256=sha256(blob).hexdigest(),
                   target_body_sha256=sha256(body(f)).hexdigest(),
                   raw_equal=sum(x == y for x, y in zip(blob, body(f), strict=True)),
                   relocations=[dict(offset=k, width=4, kind=kind, addend=add,
                                     symbol=co.symbol(symbol), destination=insert,
                                     raw=body(f)[k:k+4].hex())])

for k in (142, 402, 425):
    kind, i, add = o.relocations(s)[k]
    assert (kind, add) == (4, -4)
    dest = insert+k+4+struct.unpack_from("<i", body(insert), k)[0]
    print("helper", k, hex(dest), o.symbol(i))
    describe(*resolve(o, i), dest)

# Reuse the native packet's independently linked sdallocx, absent from Rust objects.
native = Path("research/work-items/RE-002-node115-jemalloc-source-link")
report = json.loads((native/"linked-comparison.json").read_bytes())
assert report["target_sha256"] == u.SHA256
(r,) = [r for r in report["records"] if r["start"] == 0x635de30]
assert r["builds"][0]["symbol"] == "_rjem_sdallocx"
start = r["offset"]
linked = (native/"linked-code.bin").read_bytes()[start:start+r["end"]-r["start"]]
assert linked == body(r["start"]) and r["sha256"] == sha256(linked).hexdigest()
print("external witness", hex(r["start"]), len(linked), r["sha256"])

# Task pointers are independently followed from spawn_blocking. The two
# disjoint CONTEXT operands also anchor the core-clock-dns comparison.
def disp(f, k):
    return struct.unpack_from("<i", body(f), k)[0]


context, = {disp(0x14e1e90, 23), disp(0x1606fd0, 36)}
assert context == -0x1130
tasks = {}


def task_code(obj, sec, f):
    src = obj.section(sec)
    dst = body(f)
    assert len(src) == len(dst)
    masks = []
    result = bytearray(src)
    for k, (kind, i, add) in sorted(obj.relocations(sec).items()):
        assert src[k:k+4] == bytes(4)
        if kind in (2, 4, 9):
            masks.append((k, 4))
            continue
        if kind == 23:
            assert "LOCAL_PANIC_COUNT" in obj.symbol(i) and add in (0, 8)
            result[k:k+4] = struct.pack("<i", -0x460+add)
        else:
            assert kind == 22 and add == -4 and "7context7CONTEXT" in obj.symbol(i)
            assert src[k-3:k] == bytes.fromhex("4c8b25")
            result[k-3:k+4] = bytes.fromhex("49c7c4")+struct.pack("<i", context)
        assert disp(f, k) != struct.unpack_from("<i", result, k)[0]+8
        print("TLS", hex(f), k, kind, add, obj.symbol(i), result[k-3:k+4].hex())
    assert u.same_code(result, masks, dst)
    assert not u.same_code(result, masks, dst[:-1])
    assert not u.same_code(result, masks, bytes([dst[0]^1])+dst[1:])
    frame = u.cause(obj.frame(sec, 0), t.frame(f))
    assert frame == "equal"
    print("task", hex(f), hex(t.fdes[f]["end"]), hex(t.fdes[f]["fde"]), frame, obj.name, sec,
          sha256(src).hexdigest(), sha256(dst).hexdigest(), sum(x == y for x, y in zip(src, dst)),
          ",".join(f"{k}/{r}/{add}" for k, (r, _, add) in sorted(obj.relocations(sec).items())))
    tasks[f] = (obj, sec)


spawn, v = 0x2e8e7b0, 0x645d048
assert spawn+189+disp(spawn, 185) == v and body(spawn)[182:185] == bytes.fromhex("488d35")
refs = []
for obj in obs:
    for ns, sec, x, n in obj.functions():
        if x or n != len(body(spawn)) or not same(obj, sec, spawn):
            continue
        if "spawn_blocking" in ns[0] and 185 in obj.relocations(sec):
            kind, i, add = obj.relocations(sec)[185]
            if (kind, add) == (2, -4):
                refs.append((obj, sec, ns[0], resolve(obj, i)))
(obj, sec, ns, (h, hs)), = refs
print("spawn", ns, hex(spawn+182), body(spawn)[182:189].hex())
assert describe(obj, sec, spawn) == "equal"
src = h.section(hs)
off = t._offset(".data.rel.ro", v)
dst = t.data[off:off+80]
assert src == dst and struct.unpack_from("<QQQ", src, 56) == (104, 32, 48)
print("task table", hex(v), h.name, hs, src.hex())
local = {v+j: dyn[v+j] for j in range(80) if v+j in dyn}
assert sorted(h.relocations(hs)) == [a-v for a in sorted(local)] == list(range(0, 56, 8))
rels = []
for j, (kind, i, add) in sorted(h.relocations(hs).items()):
    r, f = dyn[v+j]
    assert (kind, add, r) == (1, 0, 8)
    print("dispatch", j, hex(f), h.symbol(i))
    task_code(*resolve(h, i), f)
    rels.append(dict(offset=j, kind=r, addend=f))
result = bp.compare_data(src, dst, rels, local, v)
assert result["raw_equal"] and result["relocation_qualified"]
assert not bp.compare_data(src, dst[:56]+bytes(24), rels, local, v)["relocation_qualified"]
print("task summary", bp.summarize([result]))
edges = Counter()
for f, (obj, sec) in list(tasks.items()):
    for k, (kind, i, add) in sorted(obj.relocations(sec).items()):
        if kind == 23:
            continue
        d = f+k-add+disp(f, k)
        got = dyn.get(d) if kind == 9 else None
        dest = got[1] if got and got[0] == 8 else d
        verdict = "other"
        if dest in t.fdes:
            if dest == 0x635de30:
                assert d == 0x64df4a0 and obj.symbol(i) == "_rjem_sdallocx"
                verdict = "native"
            else:
                pair = resolve(obj, i)
                if dest in (0x2e913f0, 0x2e91590, 0x2e8d720, 0x2e8e560):
                    if dest not in tasks:
                        task_code(*pair, dest)
                    assert tasks[dest] == pair
                else:
                    assert same(*pair, dest)
                verdict = "matched"
        print("next", hex(f), k, hex(d), hex(dest), verdict, obj.symbol(i))
        edges[verdict] += 1
print("task edges", edges)

# Hold out the tail displacement. Predict it from the disjoint poll
# instruction and require the same compiler section at both references.
poll, tail = dyn[v][1], dyn[v+16][1]
assert (poll, tail) == (0x2e8e040, 0x2e8e430)
drop = poll+417+disp(poll, 413)
assert drop == 0x2e8d720
to, ts = tasks[tail]
po, ps = tasks[poll]
assert sorted(to.relocations(ts)) == [1]
kind, i, add = to.relocations(ts)[1]
assert (kind, add) == (4, -4) and "GaiResolver" in to.symbol(i)
assert resolve(to, i) == resolve(po, po.relocations(ps)[413][1]) == tasks[drop]
assert to.section(ts) == bytes.fromhex("e900000000")
placed = to.section(ts)[:1]+struct.pack("<i", drop+add-(tail+1))
assert placed == body(tail)
assert to.section(ts)[:1]+struct.pack("<i", drop+8+add-(tail+1)) != body(tail)
print("tail", hex(tail), hex(drop), to.section(ts).hex(), placed.hex(), to.symbol(i))
assert edges == Counter(matched=37, other=31, native=4)
tail_row = dict(start=tail, end=tail+len(placed), fde=t.fdes[tail]["fde"],
                symbol=h.symbol(h.relocations(hs)[16][1]), source_offset=len(blob),
                source_body_sha256=sha256(placed).hexdigest(),
                target_body_sha256=sha256(body(tail)).hexdigest(),
                original=to.section(ts).hex(), original_raw_equal=1,
                raw_equal=len(placed), relocations=[],
                placement=dict(offset=1, kind=kind, addend=add, symbol=to.symbol(i),
                               destination=drop, witness=poll+413))
blob += placed

p = Path(__file__).resolve().parent.relative_to(Path.cwd())
doc, binary = p/"records.json", p/"bodies.bin"
encoded = (json.dumps(dict(target_sha256=u.SHA256, records=[row, tail_row]), indent=2)+"\n").encode()
if mode == "--record":
    doc.write_bytes(encoded)
    binary.write_bytes(blob)
    sys.exit()
assert encoded == doc.read_bytes() and binary.read_bytes() == blob
reg = load()
pins = {str(binary): sha256(blob).hexdigest(), str(doc): sha256(encoded).hexdigest()}
w = dict(id="node115-http-extra-2e8d500", target="node115", component="foundation",
         dependency="vendored-crates", start=row["start"], end=row["end"],
         label="Hyper ExtraEnvelope<T> as ExtraInner::set at 0x2e8d500",
         source_kind="Rust 1.95.0 ThinLTO patched Hyper 0.14.16 probe",
         target_body_sha256=row["target_body_sha256"], evidence=str(doc),
         source=dict(path=str(binary), encoding="binary", offset=0,
                     length=tail_row["source_offset"], body_sha256=row["source_body_sha256"]),
         boundary_basis="Unique complete FDE and ExtraInner method slot, matching Extensions::insert",
         relocations=dict(path=str(doc), pointer=["records", 0, "relocations"]))
release = dict(id="node115-http-dns-2e8e430", target="node115", component="foundation",
               dependency="vendored-crates", start=tail, end=tail+len(placed),
               label="Tokio raw::dealloc for Hyper GaiResolver blocking task at 0x2e8e430",
               source_kind="Rust 1.95.0 ThinLTO patched Hyper 0.14.16, PLT32 placed from poll",
               target_body_sha256=tail_row["target_body_sha256"], evidence=str(doc),
               source=dict(path=str(binary), encoding="binary", offset=tail_row["source_offset"],
                           length=len(placed), body_sha256=tail_row["source_body_sha256"]),
               boundary_basis="Complete dealloc FDE, task table +16 and independent poll drop reference")
for entry in (w, release):
    hits = [v for v in reg["windows"] if v["target"] == "node115"
            and v["start"] < entry["end"] and v["end"] > entry["start"]]
    assert hits == [entry] or (mode == "--register" and not hits), hits
if mode == "--register":
    upsert_windows([w, release], shard="research/byte-windows/dep-vendored-crates-06.json", evidence=pins)
else:
    assert pins.items() <= reg["evidence_sha256"].items()
