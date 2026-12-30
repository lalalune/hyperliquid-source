"""Compare #115 Expected tables to a linked PIE and locate their callers."""
import bisect
import json
from collections import defaultdict, Counter
from hashlib import sha256
import lzma
from pathlib import Path
import struct
import sys

import capstone
import numpy as np
from elftools.elf.elffile import ELFFile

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
audit = Path("research/work-items/RE-002-node115-data-objects/objects.tsv.xz")


def raw(sec, va, n):
    at = t._offset(sec, va)
    assert t._offset(sec, va+n-1) == at+n-1
    return t.data[at:at+n]


def body(f):
    return t.body(f, t.fdes[f]["end"]-f)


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


assert sha256(audit.read_bytes()).hexdigest() == "c54a35311bb02f2216852af463835d4f17c5f443daac8d6954b18e4aa8e0ef8b"
sec = t.secs[".rela.dyn"]
dynamic = {}
for address, info, add in struct.iter_unpack("<QQq", raw(".rela.dyn", sec["address"], sec["size"])):
    assert address not in dynamic
    dynamic[address] = (info, add)
header = struct.pack("<QQQQ", 0, 0, 1, 0)

def pc(f, k):
    return f+k+4+struct.unpack_from("<i", body(f), k)[0]


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
SHARD = "research/data-windows/dep-vendored-crates-foundation-map-array.json"
INDEX = "research/data-windows.json"
kinds = {
    **{name: "PrimitiveVisitor" for name in ("u8", "u32", "u64", "usize", "i8", "i32", "i64", "f64")},
    **{f"an array of length {n}": "ArrayVisitor" for n in (2, 3, 4, 32)},
    "a map or a sequence of tuples": "small_map2de10MapVisitor",
    "a map": "BTreeMap", "a string": "StringVisitor", "unit": "UnitVisitor",
    "a boolean": "BoolVisitor", "a tuple of size 3": "TupleVisitor",
}


def probe(path):
    with path.open("rb") as stream:
        e = ELFFile(stream)
        assert e["e_type"] == "ET_DYN" and e["e_machine"] == "EM_X86_64"
        sym = e.get_section_by_name(".symtab")

        def read(sec, va, n):
            s = e.get_section_by_name(sec)
            j = va - s["sh_addr"]
            assert 0 <= j <= s["sh_size"] - n
            stream.seek(s["sh_offset"] + j)
            return stream.read(n)

        def relas(sec):
            r = e.get_section_by_name(sec)
            out = {i["r_offset"]: (i["r_info_type"], i["r_info_sym"], i["r_addend"])
                   for i in r.iter_relocations()}
            assert len(out) == r.num_relocations()
            return out

        dyn = relas(".rela.dyn")
        static = relas(".rela.data.rel.ro")
        text = relas(".rela.text")
        models = {}
        for slot, (kind, index, add) in sorted(static.items()):
            fn = sym.get_symbol(index)
            if "8Expected3fmt" not in fn.name or fn["st_size"] != 25:
                continue
            f = fn["st_value"]
            b = read(".text", f, 25)
            assert fn["st_info"]["type"] == "STT_FUNC"
            assert [j for j in range(25) if f+j in text] == [14]
            r, i, a = text[f+14]
            ptr = sym.get_symbol(i)["st_value"]+a+4
            assert r == 2 and ptr == f+18+struct.unpack_from("<i", b, 14)[0]
            assert b[11:14] == bytes.fromhex("488d35") and b[18] == 0xba
            label = read(".rodata", ptr, struct.unpack_from("<I", b, 19)[0]).decode()
            if label not in kinds:
                continue
            assert kinds[label] in fn.name and "serde_core" in fn.name
            assert (kind, add) == (1, 0) and dyn[slot] == (8, 0, f)
            va = slot-24
            assert all([j for j in range(-7, 32) if va+j in table] == [24] for table in (dyn, static))
            data = read(".data.rel.ro", va, 32)
            assert data == header
            row = dict(table=va, method=f, symbol=fn.name, code=b.hex(), literal=ptr, data=data.hex())
            if label in models:
                assert models[label]["code"] == row["code"]
            else:
                models[label] = row
                print("model", label, hex(va), hex(f), hex(ptr), b.hex(), data.hex(), fn.name)
        assert models.keys() == kinds.keys()
        return models


def identify(f):
    b = body(f)
    hits = []
    for label, model in models.items():
        source = bytes.fromhex(model["code"])
        if not u.same_code(source, [(14, 4)], b):
            continue
        ptr = pc(f, 14)
        if raw(".rodata", ptr, len(label)) != label.encode():
            continue
        assert raw(".rodata", ptr+1, len(label)) != label.encode()
        linked = source[:14]+struct.pack("<i", ptr-(f+18))+source[18:]
        assert b == linked
        assert not u.same_code(source, [(14, 4)], b[:-1])
        for i in range(len(b)):
            bad = b[:i]+bytes([b[i]^1])+b[i+1:]
            assert bad != linked and u.same_code(source, [(14, 4)], bad) == (14 <= i < 18)
        hits.append(label)
    if hits:
        label, = hits
        print("method", hex(f), hex(f+25), hex(t.fdes[f]["fde"]), hex(pc(f, 14)), b.hex(), label)
        return label


models = probe(Path(sys.argv[1])/"out/release/foundation_smallmap_content_w5")
prior = {}
with lzma.open(audit, "rt") as rows:
    for row in rows:
        va, size, kind, compared, owner = row.split("\t")
        prior[int(va, 16)] = (int(size), kind, int(compared))

records, methods = {}, {}
sec = t.secs[".data.rel.ro"]
for slot, (kind, f) in sorted(dynamic.items()):
    a = slot-24
    if not sec["address"] <= a <= sec["address"]+sec["size"]-32 or kind != 8:
        continue
    if f not in t.fdes or t.fdes[f]["end"] != f+25 or raw(".data.rel.ro", a, 32) != header:
        continue
    if f not in methods:
        methods[f] = identify(f)
    if methods[f]:
        records[a] = f
print("audit", Counter(prior.get(a) for a in records))
print("found", Counter(methods[f] for f in records.values()))
users = defaultdict(list)
for a, g, ip, k in references():
    assert pc(g, k) == a
    users[a].append((g, ip))
print("use", len(users), len(set(g for refs in users.values() for g, _ in refs)), sum(map(len, users.values())))
print("miss", [hex(a) for a in records if a not in users][:20])

assert users.keys() == records.keys() and len(records) == 761
assert len({g for refs in users.values() for g, _ in refs}) == 6191
assert sum(map(len, users.values())) == 7185


# Verify complete paired FDEs using only static text fields retained by lld.
image = (Path(sys.argv[1])/"out/release/foundation_smallmap_content_w5").read_bytes()
q = u.Image(image)
print("probe", sha256(image).hexdigest())
sec = q.secs[".rela.text"]
text = {}
for va, info, add in struct.iter_unpack("<QQq", image[sec["offset"]:sec["offset"]+sec["size"]]):
    assert va not in text
    text[va] = info & 0xffffffff, info >> 32, add
sym = list(q._symtab(".symtab", ".strtab"))
src = {r["table"]: label for label, r in models.items()}
paired = defaultdict(list)
by_shape = defaultdict(list)
for a, f in records.items():
    for g, ip in users[a]:
        by_shape[methods[f], t.fdes[g]["end"]-g, ip-g].append((a, g))
q_starts = sorted(q.fdes)
for va, (kind, i, add) in sorted(text.items()):
    v = sym[i][2]+add+4
    if kind != 2 or v not in src:
        continue
    s = q_starts[bisect.bisect_right(q_starts, va)-1]
    n = q.fdes[s]["end"]-s
    if va+4 > s+n:
        continue
    x = q.body(s, n)
    k = va-3-s
    if not any(ip == s+k and w == 7 and op == "lea" and "[rip " in arg
               for ip, w, op, arg in md.disasm_lite(x, s)):
        continue
    assert va+4+struct.unpack_from("<i", x, k+3)[0] == v
    fields = {j: text[s+j][0] for j in range(n) if s+j in text}
    for a, g in by_shape[src[v], n, k]:
        y = body(g)
        mask = [(j, 4) for j in fields]
        if not u.same_code(x, mask, y):
            continue
        assert pc(g, k+3) == a and fields[k+3] == 2
        assert not u.same_code(x, mask, y[:-1])
        assert not u.same_code(x, mask, bytes([y[0]^1])+y[1:])
        paired[g].append((s, a, k, fields))
counts = Counter()
templates = set()
chosen = defaultdict(list)
for g, links in sorted(paired.items()):
    s, a, k, fields = links[0]
    n = t.fdes[g]["end"]-g
    x, y = q.body(s, n), body(g)
    eq = sum(a == b for a, b in zip(x, y))
    frame = u.cause(q.frame(s), t.frame(g))
    counts.update(size=n, raw=eq, fields=len(fields))
    counts[frame] += 1
    if s not in templates:
        templates.add(s)
        print("S", hex(s), n, fields, x.hex(), q.names[s])
    for z, a, k, _ in links:
        if s == z:
            chosen[a].append((s, g, k))
print("paired", len(paired), len(chosen), counts, Counter(methods[records[a]] for a in chosen),
      Counter(i for edges in paired.values() for i in edges[0][3].values()))


print("templates", len(templates), "candidate multiplicities", Counter(map(len, paired.values())))
assert {k: counts[k] for k in ("size", "fields", "equal",)} == dict(size=526805, fields=21535, equal=4303)
assert (len(paired), len(chosen)) == (4303, 497)


def read_q(section, va, n):
    at = q._offset(section, va)
    assert q._offset(section, va+n-1) == at+n-1
    return image[at:at+n]


sec = q.secs[".rela.dyn"]
qrel = {p: (i, a) for p, i, a in struct.iter_unpack(
    "<QQq", read_q(".rela.dyn", sec["address"], sec["size"]))}
helpers = set()
bindings = Counter()
edges = defaultdict(list)
for g, links in sorted(paired.items()):
    s, table, k, fields = links[0]
    assert all((a0, k0, fs) == (table, k, fields) for _, a0, k0, fs in links)
    for j, kind in fields.items():
        va = s+j
        a = va+4+struct.unpack("<i", read_q(".text", va, 4))[0]
        b = pc(g, j)
        _, i, add = text[va]
        if j == k+3:
            assert a in src and b == table and src[a] == methods[records[b]]
            continue
        bindings[kind, a, b] += 1
        edges[g].append(b)
        if kind == 2 and a in (0xe081, 0xe6a9):
            n = 31 if a == 0xe081 else 30
            assert sym[i][2]+add+4 == a
            literal = read_q(".rodata", a, n)
            assert literal[-1] == 0 and literal == raw(".rodata", b, n)
            assert literal != raw(".rodata", b+1, n)
            continue
        if kind == 9:
            assert add == -4
            if a in (0x78ae0, 0x78b10):
                assert (a, b) in ((0x78ae0, 0x64df508), (0x78b10, 0x64df480))
                name = "memcpy" if a == 0x78ae0 else "malloc"
                assert qrel[a][0] & 0xffffffff == 6
                assert list(q._symtab(".dynsym", ".dynstr"))[qrel[a][0] >> 32][0] == name
                if name == "memcpy":
                    assert dynamic[b][0] & 0xffffffff == 6
                    assert list(t._symtab(".dynsym", ".dynstr"))[dynamic[b][0] >> 32][0] == name
                else:
                    assert dynamic[b] == (8, 0x6355830)
                continue
            assert qrel[a][0] == dynamic[b][0] == 8
            a, b = qrel[a][1], dynamic[b][1]
        else:
            assert kind in (2, 4) and sym[i][2]+add+4 == a
        helpers.add((a, b))
for (kind, a, b), hits in sorted(bindings.items()):
    print("B", kind, hex(a), hex(b), hits)
for a, b in sorted(helpers):
    n = q.fdes[a]["end"]-a
    assert n == t.fdes[b]["end"]-b
    x, y = q.body(a, n), body(b)
    fields = {k: text[a+k][0] for k in range(n) if a+k in text}
    assert set(fields.values()) <= {2, 4, 9}
    mask = [(k, 4) for k in fields]
    assert u.cause(q.frame(a), t.frame(b)) == "equal"
    assert u.same_code(x, mask, y) and not u.same_code(x, mask, y[:-1])
    print("H", hex(a), hex(b), n, sum(i == j for i, j in zip(x, y)),
          u.cause(q.frame(a), t.frame(b)), q.names[a], fields, x.hex(), y.hex())
assert len(helpers) == 11 and sum(bindings.values()) == 17232
print("helpers", len(helpers), sum(bindings.values()))


def compare(a, f, source, rel):
    captured = raw(".data.rel.ro", a, 32)
    slots = {j: dynamic[j] for j in range(a-7, a+32) if j in dynamic}
    assert slots == {a+24: (8, f)}
    assert prior[a][:2] == (32, "Rust vtable") and not a % 8
    result = bp.compare_data(source, captured, [rel], slots, a)
    assert result["raw_equal"] and result["relocation_qualified"]
    assert result["relocation_bytes"] == 8
    for bad, refs in ((captured[:-1], [rel]), (captured, []),
                      (captured, [dict(rel, addend=f+1)]),
                      (captured, [dict(rel, offset=16)]),
                      (captured[:-1]+b"\1", [rel])):
        try:
            bp.compare_data(source, bad, refs, slots, a)
        except ValueError:
            continue
        raise AssertionError(hex(a))
    for i in (0, 8, 16):
        bad = captured[:i]+bytes([captured[i]^1])+captured[i+1:]
        assert not bp.compare_data(source, bad, [rel], slots, a)["relocation_qualified"]
    return result


def sha(b):
    return sha256(b).hexdigest()


def kept(shard):
    """Registry rows without the extents that other packets on main already register."""
    withdrawn = json.loads((HERE/"withdrawn.json").read_bytes())
    return dict(shard, data_windows=[w for w in shard["data_windows"] if hex(w["address"]) not in withdrawn])


def register(rows, blob, write):
    # Reuse the single-method vtable emitter, supplying this packet's
    # paths and dependency allocation instead of the orderbook defaults.
    sys.path.insert(0, str(HERE.parent/"RE-006-i3915-orderbook-expected-vtables"))
    import vtables
    vtables.REL = REL
    vtables.LABELS = {"Expected": "serde_core Expected vtable for %s (%s)"}
    shard = vtables.shard([dict(r, component=vtables.REGISTERED[0]) for r in rows])
    for item in shard["data_windows"]:
        item.update(id="node115-serde-expected-%x" % item["address"], component="foundation",
                    dependency="vendored-crates",
                    source_kind="rustc 1.95.0 linked foundation_smallmap_content_w5, serde_core 1.0.229 Expected")
    # Same data registry protocol as RE-001-node115-decoder-literal-rodata.
    doc = dict(target_sha256=u.SHA256, image_sha256=sha(image), models=models, vtables=rows)
    files = {REL+"/vtables.bin": blob, REL+"/records.json": (json.dumps(doc, separators=(",", ":"))+"\n").encode()}
    reg = json.loads((ROOT/INDEX).read_bytes(), object_pairs_hook=bp.unique_object)
    assert reg["targets"]["node115"]["sha256"] == u.SHA256
    if write:
        for name, data in files.items():
            (ROOT/name).write_bytes(data)
            reg["evidence_sha256"][name] = sha(data)
        (ROOT/SHARD).write_text(json.dumps(kept(shard), separators=(",", ":"))+"\n", encoding="utf-8")
        if SHARD not in reg["shards"]:
            reg["shards"].append(SHARD)
        (ROOT/INDEX).write_text(json.dumps(reg, indent=2)+"\n", encoding="utf-8")
    for name, data in files.items():
        assert (ROOT/name).read_bytes() == data and reg["evidence_sha256"][name] == sha(data)
        print(name, len(data), sha(data))
    assert SHARD in reg["shards"] and bp.load_registry(ROOT, SHARD) == kept(shard)


assert sys.argv[2:] in ([], ["--register"])
labels = sorted(models)
blob = b"".join(bytes.fromhex(models[label]["data"]) for label in labels)
rows, checks = [], []
for a, f in sorted(records.items()):
    label = methods[f]
    off = 32*labels.index(label)
    data = blob[off:off+32]
    rel = dict(offset=24, width=8, kind=8, addend=f)
    checks.append(compare(a, f, data, rel))
    rows.append(dict(address=hex(a), trait="Expected", type=label, source_offset=off,
                     ours_sha256=sha(data), node_sha256=sha(raw(".data.rel.ro", a, 32)),
                     relocations=[rel], prior_bytes=prior[a][2], users=users[a],
                     callers=[dict(source=s, target=g, end=t.fdes[g]["end"], fde=t.fdes[g]["fde"],
                                   lea=k, other_edges=edges[g], sha256=sha(body(g)))
                              for s, g, k in chosen[a]]))
for label in labels:
    group = [a for a, f in records.items() if methods[f] == label]
    fs = {records[a] for a in group}
    eq = sum(x == y for f in fs for x, y in zip(body(f), bytes.fromhex(models[label]["code"])))
    print("summary", label, hex(min(group)), len(group), sum(not prior[a][2] for a in group),
          len(fs), eq, sum(len(users[a]) for a in group))
print(bp.summarize(checks))
register(rows, blob, "--register" in sys.argv)
