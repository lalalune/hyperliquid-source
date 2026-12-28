"""Follow the private quantity tables in two linked PIEs, without executing them."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import json
import re
import struct
import sys

import capstone

sys.path.insert(0, "tools")
import byte_progress as bp
import unwind_compare_115 as u

if not __debug__:
    raise RuntimeError("assertions required")
assert u.SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert sys.argv[2:] in ([], ["--register"])
base = Path("research/work-items")
prior = base/"RE-002-i3929-elf-quantity-tables/offline.log"
t = u.load_target()
q = u.Image((Path(sys.argv[1])/"out/release/priv_qty_bin").read_bytes())
print("node115", u.SHA256, "probe", sha256(q.data).hexdigest())


def raw(e, sec, va, n):
    j = e._offset(sec, va)
    assert e._offset(sec, va+n-1) == j+n-1
    return e.data[j:j+n]


def relas(e, name):
    sec = e.secs[name]
    items = {}
    for p, info, a in struct.iter_unpack("<QQq", raw(e, name, sec["address"], sec["size"])):
        assert p not in items
        items[p] = (info & 0xffffffff, info >> 32, a)
    return items


def dest(e, f, k):
    return f+k+4+struct.unpack("<i", raw(e, ".text", f+k, 4))[0]


def within(rel, f, n):
    return {k: rel[f+k] for k in range(n) if f+k in rel}


sym = list(q._symtab(".symtab", ".strtab"))
dyn = {e: relas(e, ".rela.dyn") for e in (q, t)}
static = relas(q, ".rela.data.rel.ro")
text = relas(q, ".rela.text")
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
cs.detail = True
seen, totals = {}, Counter()


def compare(src, f):
    n = q.fdes[src]["end"]-src
    assert f+n == t.fdes[f]["end"]
    x, y = q.body(src, n), t.body(f, n)
    fields = within(text, src, n)
    masks = [(k, 4) for k in fields]
    allowed = (2, 4, 22, 42) if f in (0x635de30, 0x6355830) else (2, 4, 9)
    assert all(r in allowed for r, _, _ in fields.values())
    assert u.same_code(x, masks, y) and not u.same_code(x, masks, y[:-1])
    assert not u.same_code(x, masks, bytes([y[0]^1])+y[1:])
    if f not in seen:
        operands = set()
        for i in cs.disasm(y, f):
            if i.mnemonic == "movdqa" and "[rip " in i.op_str:
                assert i.size == 8 and i.disp_offset == 4 and struct.unpack("<i", i.bytes[4:])[0] == i.disp
                operands.add(i.address-f+4)
            if i.disp_size == 4 and "[rip " in i.op_str:
                operands.add(i.address-f+i.disp_offset)
            if f in (0x635de30, 0x6355830) and i.mnemonic == 'mov' and i.imm_size == 4:
                operands.add(i.address-f+i.imm_offset)
            if i.imm_size == 4 and (i.group(capstone.CS_GRP_CALL) or i.group(capstone.CS_GRP_JUMP)):
                operands.add(i.address-f+i.imm_offset)
        assert set(fields) <= operands, (hex(f), set(fields)-operands, operands)
        cause = u.cause(q.frame(src), t.frame(f))
        assert cause in ("equal", "padding")
        eq = sum(a == b for a, b in zip(x, y))
        print("F", hex(src), hex(f), hex(f+n), hex(t.fdes[f]["fde"]), cause, eq,
              sha256(x).hexdigest(), sha256(y).hexdigest(), list(fields))
        totals.update({cause: 1, "bytes": n, "equal_bytes": eq, "fields": len(fields)})
        seen[f] = src
    assert src == seen[f]
    return fields


def got(src, f, k, name):
    r, index, add = text[src+k]
    symbol, kind, value = sym[index]
    assert (r, kind, add) == (9, 2, -4) and name in symbol
    a, b = dest(q, src, k), dest(t, f, k)
    assert dyn[q][a] == (8, 0, value) and dyn[t][b][:2] == (8, 0)
    assert raw(q, ".got", a, 8) == raw(t, ".got", b, 8) == bytes(8)
    target = dyn[t][b][2]
    print("got", hex(a), hex(value), hex(b), hex(target), symbol)
    return value, target


def unwind(e, p):
    b = raw(e, ".plt", p, 6)
    assert b[:2] == b"\xff\x25"
    a = p+6+struct.unpack_from("<i", b, 2)[0]
    kind, index, add = relas(e, ".rela.plt")[a]
    name = list(e._symtab(".dynsym", ".dynstr"))[index][0]
    assert (kind, name, add) == (7, "_Unwind_Resume", 0)
    print("plt", hex(p), hex(a), name)


assert sha256(prior.read_bytes()).hexdigest() == "d324f8316627c216b19cc134259c38aeffb06dacb0c2366b0e68f10ad3af3c92"
sites, uses = {}, defaultdict(list)
for line in prior.read_text(encoding="utf-8").splitlines():
    v = line.split()
    if v[0] == "table":
        sites[int(v[1], 16)] = (v[2], int(v[4], 16))
    if v[0] == "xref":
        a, ip, g = (int(v[k], 16) for k in (1, 2, 4))
        assert t.fdes[g]["end"] == g+int(v[5]) and dest(t, g, int(v[6])) == a
        assert ip+3 == g+int(v[6]) and raw(t, ".text", ip, 7).hex() == v[3]
        assert any(i == ip and op == "lea" and n == 7 for i,n,op,_ in cs.disasm_lite(t.body(g, int(v[5])), g))
        uses[a].append((g, ip))
assert sites.keys() == uses.keys() and len(sites) == 45 and sum(map(len, uses.values())) == 380

models = {}
for slot, (r, i, add) in sorted(static.items()):
    name, kind, f = sym[i]
    match = re.search(r"5first\d+\w+?_(?:\d+)([A-Z]\w+Priv)Nt", name)
    if not match or "8Expected3fmt" not in name:
        continue
    label = match[1]
    assert (r, kind, add) == (1, 2, 0)
    assert list(within(static, slot-24, 32)) == [24]
    assert within(dyn[q], slot-24, 32) == {24: (8, 0, f)}
    assert q.fdes[f]["end"] == f+141
    va = dest(q, f, 37)
    template = raw(q, ".rodata", va, 40).split(b"\0")[0]+b"\0"
    assert template.endswith(b" for "+label.encode()+b"\0")
    models.setdefault(label, (slot-24, f, template, name))
print("models", sorted(models))
assert len(models) == 7

blobs = {k: raw(q, ".data.rel.ro", a, 32) for k, (a, _, _, _) in models.items()}
edges = set()
rows = []
for a, (label, f) in sorted(sites.items()):
    addr, src, template, name = models[label]
    assert [k for k, (_, _, lit, _) in models.items()
            if raw(t, ".rodata", dest(t, f, 37), len(lit)) == lit] == [label]
    assert raw(t, ".rodata", dest(t, f, 37)+1, len(template)) != template
    assert within(dyn[t], a, 32) == {24: (8, 0, f)}
    rel = dict(offset=24, width=8, kind=8, addend=f)
    x, y = blobs[label], raw(t, ".data.rel.ro", a, 32)
    slots = {a+24: (8, f)}
    assert x == y == struct.pack("<QQQQ", 0, 0, 1, 0)
    assert bp.compare_data(x, y, [rel], slots, a)["raw_equal"]
    assert not bp.compare_data(x, bytes([1])+y[1:], [rel], slots, a)["relocation_qualified"]
    for refs in ([], [dict(rel, addend=f+1)], [dict(rel, offset=16)]):
        try:
            bp.compare_data(x, y, refs, slots, a)
        except ValueError:
            continue
        raise AssertionError(hex(a))
    rows.append(dict(address=hex(a), type=label, trait="Expected", source_offset=32*sorted(models).index(label),
                     ours_sha256=sha256(x).hexdigest(), node_sha256=sha256(y).hexdigest(),
                     probe_address=hex(addr), probe_method=hex(src), symbol=name,
                     relocations=[rel], users=uses[a]))
    print("table", hex(a), label, hex(addr), hex(f), template.hex())
    if f in seen:
        continue
    fields = compare(src, f)
    assert [(k, v[0]) for k,v in fields.items()] == [(13,2),(25,2),(37,2),(51,9),(96,9),(129,9),(137,4)]
    assert raw(q, ".rodata", dest(q, src, 13), 16) == raw(t, ".rodata", dest(t, f, 13), 16) == struct.pack("<QQ", 1, 0)
    for k in (13, 25, 37):
        _, i, add = fields[k]
        assert dest(q, src, k) == sym[i][2]+add+4
    print("destinations", [hex(dest(t, f, k)) for k in fields])
    edges.add(tuple((dest(q, src, k), dest(t, f, k)) for k in (25,51,96,129,137)))
assert len(seen) == 21 and len(edges) == 3
print("methods", totals)
(inner, release, cleanup, resume), = {row[1:] for row in edges}
assert release == cleanup
for display, *_ in sorted(edges):
    assert list(compare(*display)) == [15]
    compare(*got(*display, 15, "Formatter3pad"))
compare(*got(src, f, 51, "format_inner"))
left, right = got(src, f, 96, "sdallocx")
assert got(src, f, 129, "sdallocx") == (left, right)
# The retained relocations describe the input instructions before LLD
# relaxed the two GOT loads to LEA and the TLS load to a MOV immediate.
source_map = base/"RE-002-node115-jemalloc-source-link/linked-comparison.json"
assert sha256(source_map.read_bytes()).hexdigest() == "9ddce9dd765b12be5022ce8f018349e0a49fc6a9a907956143dac467c640fbf0"
doc = json.loads(source_map.read_bytes())
assert doc["target_sha256"] == u.SHA256
r, = (r for r in doc["records"] if r["start"] == right)
assert right == 0x635de30 and r["end"] == right+165
build, = r["builds"]
assert build["symbol"] == "_rjem_sdallocx"
fields = compare(left, right)
assert list(fields) == [36, 47, 58, 161]
linked = bytearray(q.body(left, 165))
for k, kind, symbol, value, add in build["fields"]:
    typ, i, delta = fields[k]
    assert (kind, symbol, add) == (typ, sym[i][0], delta) and delta == -4
    if kind == 22:
        assert linked[k-3:k] == bytes.fromhex("49c7c0") and sym[i][1] == 6
        assert struct.unpack_from("<i", linked, k)[0] == -2680
        assert value == -4264
        s, v = q.secs[".tdata"], t.secs[".tdata"]
        assert raw(q, ".tdata", s["address"]+sym[i][2], 2632) == raw(t, ".tdata", v["address"]+v["size"]-2632, 2632)
        placed = value
    else:
        assert dest(q, left, k) == sym[i][2]
        if kind == 42:
            assert linked[k-3:k-1] in (b"\x48\x8d", b"\x4c\x8d")
            t._offset(".bss", value)
        else:
            assert kind == 4 and linked[k-1] == 0xe9 and value in t.fdes
        placed = value+add-(right+k)
    print("allocator field", k, kind, symbol, hex(sym[i][2]), hex(value), placed)
    struct.pack_into("<i", linked, k, placed)
assert sha256(linked).hexdigest() == r["sha256"] and linked == t.body(right, 165)
for k in range(len(linked)):
    bad = linked.copy()
    bad[k] ^= 1
    assert bad != t.body(right, 165)
print("sdallocx placed", linked.hex())
for e, p in zip((q,t), resume):
    unwind(e, p)
print("format path", totals)
assert {k: totals[k] for k in ("bytes", "fields", "equal", "padding",)} == dict(bytes=4656, fields=169, equal=15, padding=12)
for k in (267, 293):
    src = seen[0x167fa70]
    x, y = dest(q, src, k), dest(t, 0x167fa70, k)
    b = raw(q, ".rodata", x, 16)
    assert b == raw(t, ".rodata", y, 16) != raw(t, ".rodata", y+1, 16)
    print("pad SIMD", k, hex(x), hex(y), b.hex())


def register(write):
    here = Path(__file__).resolve().parent
    root = here.parents[2]
    rel = here.relative_to(root).as_posix()
    sys.path.insert(0, str(base/"RE-006-i3915-orderbook-expected-vtables"))
    import vtables
    vtables.REL = rel
    shard = vtables.shard([dict(r, component=vtables.REGISTERED[0]) for r in rows])
    for item in shard["data_windows"]:
        item.update(id="node115-qty-expected-%x" % item["address"], component="assets",
                    source_kind="rustc 1.95.0 priv_qty_bin linked private quantity visitor")
    path = "research/data-windows/fp-assets-quantity-expected.json"
    index = root/"research/data-windows.json"
    reg = json.loads(index.read_bytes(), object_pairs_hook=bp.unique_object)
    assert reg["targets"]["node115"]["sha256"] == u.SHA256
    doc = dict(target_sha256=u.SHA256, vtables=rows)
    files = {"vtables.bin": b"".join(blobs[k] for k in sorted(blobs)),
             "records.json": (json.dumps(doc, indent=1)+"\n").encode()}
    if write:
        for name, data in files.items():
            (here/name).write_bytes(data)
            reg["evidence_sha256"][rel+"/"+name] = sha256(data).hexdigest()
        (root/path).write_text(json.dumps(shard, indent=1)+"\n", encoding="utf-8")
        if path not in reg["shards"]:
            reg["shards"].append(path)
        index.write_text(json.dumps(reg, indent=2)+"\n", encoding="utf-8")
    for name, data in files.items():
        assert (here/name).read_bytes() == data
        assert reg["evidence_sha256"][rel+"/"+name] == sha256(data).hexdigest()
        print(name, len(data), sha256(data).hexdigest())
    assert path in reg["shards"] and bp.load_registry(root, path) == shard


# Resolve all seven GOT calls in format_inner plus pad's character counter.
for f, k, name in [(0x167fa70, 189, "do_count_chars"),
                   (0x141e3a0, 222, "_rjem_malloc"),
                   (0x141e3a0, 241, "handle_error"),
                   (0x141e3a0, 288, "fmt5write"),
                   (0x141e3a0, 359, "unwrap_failed"),
                   (0x141e3a0, 372, "handle_error"),
                   (0x141e3a0, 396, "sdallocx")]:
    compare(*got(seen[f], f, k, name))

# The Writer, Debug error and panic Location are complete independent
# objects. Check the static input and both dynamic relocations per slot.
f = 0x141e3a0
for k, n, slots in [(272, 48, {0: "drop_in_place", 24: "write_str", 32: "write_char", 40: "write_fmt"}),
                    (337, 32, {24: "Debug3fmt"}), (344, 24, {0: "path"})]:
    a, b = dest(q, seen[f], k), dest(t, f, k)
    x, y = (raw(e, ".data.rel.ro", va, n) for e,va in [(q,a),(t,b)])
    assert x == y and within(static,a,n).keys() == slots.keys()
    assert within(dyn[q],a,n).keys() == within(dyn[t],b,n).keys() == slots.keys()
    print("format data", k, hex(a), hex(b), x.hex())
    rels = []
    for j, role in slots.items():
        typ, i, add = static[a+j]
        src = sym[i][2]+add
        assert typ == 1 and dyn[q][a+j] == (8,0,src)
        assert dyn[t][b+j][:2] == (8,0)
        target = dyn[t][b+j][2]
        rels.append(dict(offset=j, width=8, kind=8, addend=target))
        print("ref", j, role, hex(src), hex(target), q.names.get(src))
        if role == "path":
            path = raw(q,".rodata",src,72)
            assert path == raw(t,".rodata",target,72) and path.endswith(b"alloc/src/fmt.rs")
            print("location", path, struct.unpack("<QQII",x))
        else:
            assert role in q.names[src]
            compare(src, target)
    actual = {b+j:(kind, target) for j,(kind,_,target) in within(dyn[t],b,n).items()}
    assert bp.compare_data(x, y, rels, actual, b)["raw_equal"]
    for r in rels:
        try:
            bp.compare_data(x, y, [v for v in rels if v != r], actual, b)
        except ValueError:
            continue
        raise AssertionError(hex(b))
assert {k: totals[k] for k in ("bytes", "fields", "equal", "padding",)} == dict(bytes=7290, fields=191, equal=25, padding=12)
print("expanded", totals)
msg = raw(q, ".rodata", dest(q, seen[f], 330), 86)
assert msg == raw(t, ".rodata", dest(t, f, 330), 86)
assert msg != raw(t, ".rodata", dest(t, f, 330)+1, 86)
assert raw(t, ".text", f+352, 5) == bytes.fromhex("be56000000")
assert (dest(q, seen[f], 404), dest(t, f, 404)) == resume
print("message", msg.hex())

register("--register" in sys.argv)
