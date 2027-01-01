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
SHARD = "research/data-windows/dep-vendored-crates-foundation-expected.json"
INDEX = "research/data-windows.json"
kinds = {"a tuple of size 2": "TupleVisitor", "a sequence": "VecVisitor",
         "option": "OptionVisitor", "field identifier": "FieldVisitor",
         "variant identifier": "FieldVisitor"}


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
            assert all([j for j in range(32) if va+j in table] == [24] for table in (dyn, static))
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


models = probe(Path(sys.argv[1])/"out/release/priv_qty_bin")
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

assert users.keys() == records.keys() and len(records) == 4327
assert len({g for refs in users.values() for g, _ in refs}) == 17061
assert sum(map(len, users.values())) == 19220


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
                    source_kind="rustc 1.95.0 linked priv_qty_bin, serde_core 1.0.229 Expected")
    # Same data registry protocol as RE-001-node115-decoder-literal-rodata.
    doc = dict(target_sha256=u.SHA256, models=models, vtables=rows)
    files = {REL+"/vtables.bin": blob, REL+"/records.json": (json.dumps(doc, separators=(",", ":"), sort_keys=True)+"\n").encode()}
    reg = json.loads((ROOT/INDEX).read_bytes(), object_pairs_hook=bp.unique_object)
    assert reg["targets"]["node115"]["sha256"] == u.SHA256
    if write:
        for name, data in files.items():
            (ROOT/name).write_bytes(data)
            reg["evidence_sha256"][name] = sha(data)
        (ROOT/SHARD).write_text(json.dumps(kept(shard), separators=(",", ":"), sort_keys=True)+"\n")
        if SHARD not in reg["shards"]:
            reg["shards"].append(SHARD)
        (ROOT/INDEX).write_text(json.dumps(reg, indent=2, sort_keys=True)+"\n")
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
    src = blob[off:off+32]
    rel = dict(offset=24, width=8, kind=8, addend=f)
    checks.append(compare(a, f, src, rel))
    rows.append(dict(address=hex(a), trait="Expected", type=label, source_offset=off,
                     ours_sha256=sha(src), node_sha256=sha(raw(".data.rel.ro", a, 32)),
                     relocations=[rel], prior_bytes=prior[a][2], users=users[a]))
for label in labels:
    group = [a for a, f in records.items() if methods[f] == label]
    fs = {records[a] for a in group}
    eq = sum(x == y for f in fs for x, y in zip(body(f), bytes.fromhex(models[label]["code"])))
    print("summary", label, hex(min(group)), len(group), sum(not prior[a][2] for a in group),
          len(fs), eq, sum(len(users[a]) for a in group))
print(bp.summarize(checks))
register(rows, blob, "--register" in sys.argv)
