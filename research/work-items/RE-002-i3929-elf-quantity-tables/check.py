"""Compare #115 private-quantity readers, visitors, GOT slots and RELRO objects."""
import json
from collections import defaultdict, Counter
from hashlib import sha256
import lzma
from pathlib import Path
import struct
import sys

import capstone

sys.path.insert(0, "tools")
from vaults_registry_i3925 import load
import bisect
import re
import byte_progress as bp
import unwind_compare_115 as u

if not __debug__:
    raise RuntimeError("assertions required")
assert u.SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
t = u.load_target()
print("Linux AMD64 node #115", u.SHA256)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
audit = Path("research/work-items/RE-002-node115-data-objects/objects.tsv.xz")


def raw(sec, va, n):
    at = t._offset(sec, va)
    assert t._offset(sec, va+n-1) == at+n-1
    return t.data[at:at+n]


def body(f):
    return t.body(f, t.fdes[f]["end"]-f)


def same(o, s, f):
    return (f in t.fdes and all(r in (2, 4, 9) for r, _, _ in o.relocations(s).values())
            and u.same_code(o.section(s), [(k, 4) for k in sorted(o.relocations(s))], body(f)))


def resolve(o, i):
    _, _, s, x, _ = o.syms[i]
    if s:
        return (o, s) if x == 0 else None
    refs = index.get((o.group, o.symbol(i)), [])
    if len(refs) == 1:
        return refs[0]
    return None


assert sha256(audit.read_bytes()).hexdigest() == "c54a35311bb02f2216852af463835d4f17c5f443daac8d6954b18e4aa8e0ef8b"
sec = t.secs[".rela.dyn"]
dynamic = {}
for address, info, add in struct.iter_unpack("<QQq", raw(".rela.dyn", sec["address"], sec["size"])):
    assert address not in dynamic
    dynamic[address] = (info, add)
header = struct.pack("<QQQQ", 0, 0, 1, 0)
root = Path(sys.argv[1])
index = defaultdict(list)
objects = []
family = Path(sys.argv[2])
for path in sorted(root.glob("*/release/deps/*.rcgu.o")) + sorted(family.glob("out/release/deps/*.rcgu.o")):
    if "no-opt" in path.name or "pre-lto" in path.name:
        continue
    obj = u.Object(path.read_bytes())
    obj.group = "family" if family in path.parents else path.relative_to(root).parts[0]
    obj.name = obj.group + "/" + path.name
    objects.append(obj)
    for pos, typ, s, x, n in obj.syms:
        if typ in (1, 2) and s and n and x == 0 and n == len(obj.section(s)):
            index[obj.group, obj.text(pos)].append((obj, s))


def pc(f, k):
    return f+k+4+struct.unpack_from("<i", body(f), k)[0]


def check_data(a, o, s, j, ptr):
    b = o.section(s)
    got = raw(".data.rel.ro", a, len(b))
    slot = {a+k: dynamic[a+k] for k in range(len(b)) if a+k in dynamic}
    rel = dict(offset=j, kind=8, addend=ptr)
    result = bp.compare_data(b, got, [rel], slot, a)
    assert result["raw_equal"] and result["relocation_qualified"]
    bad = got[:8]+bytes([got[8] ^ 1])+got[9:]
    assert not bp.compare_data(b, bad, [rel], slot, a)["relocation_qualified"]
    for candidate, refs in ((got[:-1], [rel]), (got, []), (got, [dict(rel, addend=ptr+1)])):
        try:
            bp.compare_data(b, candidate, refs, slot, a)
        except ValueError:
            continue
        raise AssertionError("corruption accepted")
    if a not in data:
        print("D", hex(a), b.hex(), j, hex(ptr), prior[a])
        data[a] = result
    assert result == data[a]


def check_code(f, o, s):
    assert same(o, s, f)
    dst, src = body(f), o.section(s)
    fields = sorted(o.relocations(s))
    masks = [(j, 4) for j in fields]
    assert len({i for k in fields for i in range(k, k+4)}) == 4*len(fields)
    assert not u.same_code(src, masks, dst[:-1])
    assert not u.same_code(src, masks, bytes([dst[0]^1])+dst[1:])
    if f in code:
        assert code[f][0] == u.cause(o.frame(s, 0), t.frame(f))
    else:
        operands = set()
        md.detail = True
        for ins in md.disasm(dst, f):
            if ins.disp_size == 4 and "[rip " in ins.op_str:
                operands.add(ins.address-f+ins.disp_offset)
            if ins.imm_size == 4 and (ins.group(capstone.CS_GRP_JUMP) or ins.group(capstone.CS_GRP_CALL)):
                operands.add(ins.address-f+ins.imm_offset)
        assert set(fields) <= operands
        cause = u.cause(o.frame(s, 0), t.frame(f))
        eq = sum(a == b for a, b in zip(dst, src))
        print("F", hex(f), hex(t.fdes[f]["end"]), hex(t.fdes[f]["fde"]), cause,
              sha256(src).hexdigest(), sha256(dst).hexdigest(), eq, len(fields), ",".join(map(str, fields)) or "-")
        code[f] = cause, eq, len(fields)


prior = {}
with lzma.open(audit, "rt") as rows:
    for row in rows:
        va, size, kind, compared, owner = row.split("\t")
        a = int(va, 16)
        prior[a] = int(compared)
# A pooled string can occupy a nonzero subrange of a data section.
pool = defaultdict(list)
for o in objects:
    for pos, typ, s, x, n in o.syms:
        if typ == 1 and s and n and o.text(pos):
            pool[o.group, o.text(pos)].append((o, s, x, n))


def data_ref(o, s, k):
    r, i, add = o.relocations(s)[k]
    assert (r, add) == (2, -4)
    _, _, d, x, n = o.syms[i]
    if d:
        return o.section(d)[x:x+n] if n else o.section(d)[x:]
    (q, d, x, n), = pool[o.group, o.symbol(i)]
    return q.section(d)[x:x+n]


def location(o, s, a):
    b = o.section(s)
    assert len(b) == 24 and sorted(o.relocations(s)) == [0]
    kind, i, add = o.relocations(s)[0]
    _, _, ps, off, _ = o.syms[i]
    assert kind == 1 and ps and off+add >= 0
    zero, n, line, col = struct.unpack("<QQII", b)
    ptr = dynamic[a][1]
    path = o.section(ps)[off+add:off+add+n]
    assert not zero and path == raw(".rodata", ptr, n) != raw(".rodata", ptr+1, n)
    assert path.startswith(b"/home/ubuntu/hl/code_Mainnet/z_vendor/")
    check_data(a, o, s, 0, ptr)
    locations[a] = path.decode(), line, col
    return line, col


data, code, locations = {}, {}, {}
# Resolve the lazy-binding jump through the ELF's symbol index.
stub = raw(".plt", 0x63f0a50, 6)
assert stub[:2] == bytes.fromhex("ff25")
slot = 0x63f0a56+struct.unpack_from("<i", stub, 2)[0]
section = t.secs[".rela.plt"]
entries = struct.iter_unpack("<QQq", raw(".rela.plt", section["address"], section["size"]))
(info, delta), = [(info, delta) for at, info, delta in entries if at == slot]
assert slot == 0x64ee178 and (info & 0xffffffff, delta) == (7, 0)
symbol = list(t._symtab(".dynsym", ".dynstr"))[info >> 32][0]
assert symbol == "_Unwind_Resume"
print("PLT", stub.hex(), hex(slot), info >> 32, symbol)

# (expected private type stem, vtable, a containing caller FDE, call site)
sites = {
    0x25de660: ("Ntl", 0x644f818, 0x1f2f2b0, 0x1f2f9bf),
    0x25decf0: ("Ntl", 0x644f878, 0x1ea8510, 0x1ea874a),
    0x25e0210: ("Ntl", 0x644f858, 0x1f64650, 0x1f647f5),
    0x25e08a0: ("Ntl", 0x644f838, 0x1ea9800, 0x1ea9d98),
    0x269d730: ("Sz", 0x644b9f8, 0x1ebf600, 0x1ebfeda),
    0x269de40: ("Sz", 0x644b9d8, 0x1e3e8f0, 0x1e3e9d8),
    0x26fd6c0: ("Wei", 0x6431d50, 0x1d793e0, 0x1d7ad61),
    0x369cc10: ("Wei", 0x6482cb8, 0x3fe5fa0, 0x3fe6139),
    0x46a6d80: ("Ntl", 0x6482d38, 0x402c950, 0x402cb8b),
    0x46a7390: ("Ntl", 0x6482cd8, 0x410e000, 0x410e70f),
    0x46a8200: ("BigNtl", 0x6482bd8, 0x408f330, 0x408f7d9),
    0x46a8910: ("Ntl", 0x6482a98, 0x3ff2cc0, 0x3ff2e55),
    0x46a8f20: ("Ntl", 0x6482e78, 0x4012050, 0x40125fe),
    0x50bf0d0: ("Ntl", 0x649a898, 0x5260120, 0x5260281),
}
sources = {}
for o in objects:
    for names, s, x, n in o.functions():
        name = names[0]
        if x or "StrRead" not in name or "11Deserialize11deserialize" not in name:
            continue
        for ty, module in (("Wei", "3wei"), ("Ntl", "3qty"), ("Sz", "4size"), ("BigNtl", "3big")):
            if "7structs"+module+"1__" in name and ty in name:
                assert n == len(o.section(s)) and (n, ty) not in sources
                sources[n, ty] = o, s


def jump_table(f, o, s):
    # Only test the reader's own dispatch. No .rodata registration.
    addr = pc(f, 229)
    q, d = resolve(o, o.relocations(s)[229][1])
    assert q == o and q.section(d) == bytes(132)
    fields = q.relocations(d)
    assert sorted(fields) == list(range(0, 132, 4))
    starts = {a for a, *_ in md.disasm_lite(body(f), f)}
    placed = bytearray()
    delta = []
    for j, (r, i, add) in sorted(fields.items()):
        assert r == 2 and resolve(q, i) == (o, s)
        off = add-j
        assert f+off in starts
        delta.append(off)
        placed.extend(struct.pack("<i", f+off-addr))
    assert placed == raw(".rodata", addr, 132) != raw(".rodata", addr+4, 132)
    assert len(set(delta)) == 6
    assert [i+91 for i, x in enumerate(delta) if x != delta[1]] == list(b"[fnt{")
    print("switch", hex(f), hex(addr), sha256(placed).hexdigest(), delta)


def template(ty, signed):
    tail = b" for "+ty.encode()+b"Priv"+(b" when visiting i64" if signed else b"")
    return (b"\x0einvalid value " if signed else b"\x03u64")+bytes([192, len(tail)])+tail+b"\0"


windows, mismatches, got = [], {}, {}
checked = set()
for f, (ty, table, caller, ip) in sites.items():
    assert (ip, 5, "call", hex(f)) in md.disasm_lite(body(caller), caller)
    print("caller", hex(caller), hex(t.fdes[caller]["end"]), hex(t.fdes[caller]["fde"]),
          hex(ip), body(caller)[ip-caller:ip-caller+5].hex(), hex(f))
    o, s = sources[len(body(f)), ty]
    check_code(f, o, s)
    assert raw(".text", f, len(body(f))) == body(f)
    windows.append((f, (o, s), f"JSON unsigned quantity reader via {ty}Priv, public wrapper unresolved"))
    assert len(o.relocations(s)) == 40
    assert all(o.section(s)[k:k+4] == bytes(4) for k in o.relocations(s))
    jump_table(f, o, s)
    seq, neg = pc(f, 297), pc(f, 537)
    assert pc(f, 752) == pc(f, 1091) == pc(seq, 152) == table
    q, d = resolve(o, o.relocations(s)[752][1])
    assert q.section(d) == header and sorted(q.relocations(d)) == [24]
    kind, i, add = q.relocations(d)[24]
    assert (kind, add) == (1, 0)
    fmt = dynamic[table+24][1]
    check_data(table, q, d, 24, fmt)
    refs = [(f, o, s), (seq, *resolve(o, o.relocations(s)[297][1])),
            (neg, *resolve(o, o.relocations(s)[537][1])), (fmt, *resolve(q, i))]
    print("path", ty, *map(hex, (f, seq, neg, table, fmt)))
    for g, obj, sec in refs:
        check_code(g, obj, sec)
        if g != f:
            assert ty+"Priv" in obj.section_name(sec)
        if g in checked:
            continue
        checked.add(g)
        print("source", hex(g), obj.name, sec, obj.section_name(sec))
        for k, (r, sym, add) in sorted(obj.relocations(sec).items()):
            assert r in (2, 4, 9) and add == -4
            name, ref = obj.symbol(sym), resolve(obj, sym)
            a = dest = pc(g, k)
            if r == 9:
                typ, dest = dynamic[a]
                assert typ == 8 and dest in t.fdes and raw(".got", a, 8) == bytes(8)
                assert got.setdefault(a, dest) == dest
            print("edge", hex(g), k, r, hex(a), hex(dest), name)
            if a == table:
                assert r == 2 and ref == (q, d)
            elif g == f and k == 229:
                assert r == 2
            elif (g, k) in ((fmt, 13), (fmt, 37), (neg, 25)):
                want = struct.pack("<QQ", 1, 0) if k == 13 else template(ty, g == neg)
                lit = data_ref(obj, sec, k)
                assert lit[:len(want)] == want == raw(".rodata", a, len(want))
                assert raw(".rodata", a+1, len(want)) != want
                print("literal", hex(a), want)
            elif r == 2 and a not in t.fdes:
                assert g == f and location(*ref, a) in ((570, 9), (1434, 17), (1445, 17))
            elif name == "sdallocx":
                assert (r, a, dest) == (9, 0x64df4a0, 0x635de30)
            elif name == "_Unwind_Resume":
                assert (r, a) == (4, 0x63f0a50)
            elif same(*ref, dest):
                check_code(dest, *ref)
            else:
                assert dest in t.fdes
                mismatches[dest] = len(body(dest)), len(ref[0].section(ref[1]))

assert same(*sources[1550, "Ntl"], 0x46a8200)
wrong = template("Ntl", False)
big_method = dynamic[sites[0x46a8200][1]+24][1]
assert raw(".rodata", pc(big_method, 37), len(wrong)) != wrong
assert len(got) == 8 and len(data) == 29 and len(locations) == 15
assert Counter(v[0] for v in code.values()) == {"equal": 71, "padding": 12}
assert Counter(mismatches.values()) == {(102, 207): 3, (71, 207): 3, (619, 1069): 1,
                                         (206, 160): 4, (209, 163): 1}
assert not same(*sources[1544, "Ntl"], 0x46a8200)
for a, v in sorted(locations.items()):
    print("location", hex(a), *v)
print("GOT", [(hex(a), hex(d)) for a, d in sorted(got.items())])
print("mismatches", [(hex(k), *v) for k, v in mismatches.items()])
print("unwind", Counter(v[0] for v in code.values()))
print("data", bp.summarize(list(data.values())))
records, blob = [], b""
for f, (o, s), label in windows:
    src = o.section(s)
    rels = [dict(offset=k, width=4, kind=r, addend=add, destination=hex(pc(f, k)), symbol=o.symbol(i))
            for k, (r, i, add) in sorted(o.relocations(s).items())]
    record = dict(start=f, end=f+len(src), fde=t.fdes[f]["fde"], label=label, source_offset=len(blob),
                  target_body_sha256=sha256(body(f)).hexdigest(), source_body_sha256=sha256(src).hexdigest(),
                  symbol=o.section_name(s), object=o.name, section=s, relocations=rels, raw_equal=code[f][1])
    assert bp.compare(src, body(f), rels)["relocation_qualified"]
    records.append(record)
    blob += src
print("windows", len(blob), sum(w["raw_equal"] for w in records), sum(len(w["relocations"]) for w in records))
base_dir = Path(__file__).resolve().parent.relative_to(Path.cwd())
doc, binary = base_dir/"records.json", base_dir/"body.bin"
encoded = (json.dumps(dict(target_sha256=u.SHA256, records=records), indent=2)+"\n").encode()
assert encoded == doc.read_bytes() and blob == binary.read_bytes()
reg = load()
# Independent placed comparisons from three earlier packets. Do not use
# their bytes to fill any field in this build.
prior_windows = {w["start"]: w for w in reg["windows"] if w["target"] == "node115"}
for f in sorted(mismatches):
    w = prior_windows[f]
    src = w["source"]
    path = Path(src["path"])
    assert src["encoding"] == "binary" and w["end"] == t.fdes[f]["end"]
    placed = path.read_bytes()
    assert sha256(placed).hexdigest() == reg["evidence_sha256"][str(path)]
    off = src["offset"]
    assert placed[off:off+src["length"]] == body(f)
    assert src["body_sha256"] == sha256(body(f)).hexdigest()
    print("placed", hex(f), path, off, src["length"], src["body_sha256"])


# A second build exercises both JSON and MessagePack. Start at the
# compiled vtable slots, then find their users in the same build.
code = {}
errors, family_got = Counter(), Counter()
models = {}
for o in objects:
    if o.group != "family":
        continue
    for s in o.rela:
        if o.section(s) != header or sorted(o.relocations(s)) != [24]:
            continue
        kind, sym, add = o.relocations(s)[24]
        ref = resolve(o, sym)
        if not ref:
            continue
        q, d = ref
        name = q.section_name(d)
        if "8priv_qty5first" not in name or "Priv" not in name:
            continue
        assert (kind, add) == (1, 0) and "8Expected3fmt" in name
        assert len(q.section(d)) == 141
        assert sorted(q.relocations(d)) == [13, 25, 37, 51, 96, 129, 137]
        assert data_ref(q, d, 13)[:16] == struct.pack("<QQ", 1, 0)
        lit = data_ref(q, d, 37)
        ty = lit.split()[-1].rstrip(b"\0").decode()
        assert ty in name and ty not in models
        primitive = b"NonZeroU64" if ty == "PxPriv" else b"i64" if ty in ("SziPriv", "NtliPriv") else b"u64"
        suffix = b" for "+ty.encode()
        assert lit == bytes([len(primitive)])+primitive+bytes([192, len(suffix)])+suffix+b"\0"
        models[ty] = (o, s), ref, lit
        print("model", ty, o.name, s, q.name, d, name, lit.hex())
assert len(models) == 7
consumers = defaultdict(list)
by_table = {m[0]: ty for ty, m in models.items()}
for o in objects:
    if o.group != "family":
        continue
    for names, s, x, n in o.functions():
        if x or n not in (105, 110, 111, 115, 182, 192, 392) or n != len(o.section(s)):
            continue
        for k, (r, sym, add) in sorted(o.relocations(s).items()):
            if (r, add) != (2, -4):
                continue
            ty = by_table.get(resolve(o, sym))
            if ty:
                assert ty in names[0] and "Visitor" in names[0]
                consumers[ty, n, k].append((o, s))
                print("consumer", ty, n, k, o.name, s, names[0])

# Check every RELRO RELATIVE entry into an FDE of this size, including
# those with a different header or format template. Use all seven
# source literals to discriminate the otherwise identical code.
relro = t.secs[".data.rel.ro"]
tables = {}
candidates = Counter()
for slot, (kind, f) in sorted(dynamic.items()):
    if kind != 8 or not relro["address"] <= slot < relro["address"]+relro["size"]:
        continue
    if f not in t.fdes or len(body(f)) != 141:
        continue
    candidates["extent"] += 1
    possible = [ty for ty, (_, ref, _) in models.items() if same(*ref, f)]
    if not possible:
        continue
    candidates["body"] += 1
    assert len(possible) == 7
    addr = pc(f, 37)
    ty, = [ty for ty, (_, _, lit) in models.items() if raw(".rodata", addr, len(lit)) == lit]
    (o, s), (q, d), lit = models[ty]
    a = slot-24
    check_data(a, o, s, 24, f)
    check_code(f, q, d)
    assert raw(".rodata", addr+1, len(lit)) != lit
    assert raw(".rodata", pc(f, 13), 16) == data_ref(q, d, 13)[:16]
    assert [pc(f, k) for k in (51, 96, 129, 137)] == [0x64df6e8, 0x64df4a0, 0x64df4a0, 0x63f0a50]
    assert same(*resolve(q, q.relocations(d)[25][1]), pc(f, 25))
    tables[a] = (ty, f)
    print("table", hex(a), ty, hex(slot), hex(f), hex(addr), [hex(pc(f, k)) for k in sorted(q.relocations(d))])
assert len(tables) == 45 and len(set(tables.values())) == 21
assert all(tables[a][0] == ty+"Priv" for ty, a, _, _ in sites.values())

text_sec = t.secs[".text"]
base = text_sec["address"]
text = raw(".text", base, text_sec["size"])
starts = sorted(t.fdes)
seen, matched, unresolved = Counter(), {}, Counter()
# RIP-relative, 64-bit LEA only. Require a decoded instruction in a
# complete FDE as well as the signed displacement.
for match in re.finditer(rb"(?=[\x48-\x4f]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]....)", text, re.S):
    ip = base + match.start()
    a = ip + 7 + struct.unpack_from("<i", text, match.start()+3)[0]
    if a not in tables:
        continue
    g = starts[bisect.bisect_right(starts, ip)-1]
    if ip+7 > t.fdes[g]["end"] or not any(v == ip and n == 7 and op == "lea"
                                           for v, n, op, _ in md.disasm_lite(body(g), g)):
        continue
    ty, f = tables[a]
    n, k = len(body(g)), ip-g+3
    assert pc(g, k) == a
    seen[a] += 1
    hits = [(o, s) for o, s in consumers[ty, n, k] if same(o, s, g)]
    if hits:
        o, s = hits[0]
        check_code(g, o, s)
        if n == 392 or n < 120:
            keys = sorted(o.relocations(s))
            assert len(keys) == 5
            if n == 392:
                assert keys == [108, 138, 155, 249, 293]
                err = pc(g, 108)
                q, d = resolve(o, o.relocations(s)[108][1])
                assert sorted(q.relocations(d)) == [0] and len(q.section(d)) == 24
                kind, sym, add = q.relocations(d)[0]
                assert (kind, add) == (1, 0)
                ptr = dynamic[err][1]
                assert struct.unpack("<QQQ", q.section(d)) == (0, 27, 37)
                assert q.section(q.syms[sym][2]) == raw(".rodata", ptr, 27) == b"failed to fill whole buffer"
                check_data(err, q, d, 0, ptr)
                errors[err] += 1
                got_key = 249
                expected = 0x64e2588 if ty == "PxPriv" else 0x64e2570 if ty in ("SziPriv", "NtliPriv") else 0x64e2580
            else:
                got_key = keys[1]
                expected = 0x64dfed0
                template_bytes = data_ref(o, s, keys[3])
                assert template_bytes == raw(".rodata", pc(g, keys[3]), len(template_bytes))
            addr = pc(g, got_key)
            assert addr == expected and o.relocations(s)[got_key][0] == 9
            kind, dst = dynamic[addr]
            assert kind == 8 and dst in t.fdes and raw(".got", addr, 8) == bytes(8)
            family_got[addr, dst] += 1
        matched[g] = n
        status = [(s1, o1.name) for o1, s1 in hits]
        fields = [hex(pc(g, j)) for j in sorted(o.relocations(s))]
    else:
        status, fields = "reader" if g in sites else "open", []
        if g not in sites:
            unresolved[n] += 1
    print("xref", hex(a), hex(ip), body(g)[k-3:k+4].hex(), hex(g), n, k, status, fields)
assert len(seen) == 45 and sum(seen.values()) == 380
assert len(matched) == 312 and sum(unresolved.values()) == 40
assert Counter(errors.values()) == {15: 3}
assert len(family_got) == 4 and sum(family_got.values()) == 285
print("errors", [(hex(a), n) for a, n in sorted(errors.items())])
print("family GOT", [(hex(a), hex(b), n) for (a, b), n in sorted(family_got.items())])
print("selection", candidates, Counter(seen.values()), sum(seen.values()))
print("matched", Counter(matched.values()), "open sites", unresolved)
print("family bytes", sum(matched.values()), sum(code[g][1] for g in matched), sum(code[g][2] for g in matched))
print("union", bp.summarize(list(data.values())), Counter(v[0] for v in code.values()))
print("zero-prior", bp.summarize([row for a, row in data.items() if prior[a] == 0]))
