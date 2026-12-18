"""RR04. Compare the four proof producers and the common insertion path."""
import bisect
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

import capstone
import numpy as np

sys.path.insert(0, "tools")
import unwind_compare_115 as u
from vaults_registry_i3925 import load, upsert_windows

if not __debug__:
    raise RuntimeError("assertions required")
assert u.SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
t = u.load_target()
mode, build, control = sys.argv[1:]
assert mode in ("--record", "--check", "--register")
print("Linux AMD64 node #115", u.SHA256)
starts = sorted(t.fdes)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
targets = [0x1433770, 0x1447e00, 0x4315280, 0x5bd5680]
insert = 0x1454470
rows, blob = [], bytearray()


def digest(b):
    return sha256(b).hexdigest()


def raw(a, n, sec=".data.rel.ro"):
    p = t._offset(sec, a)
    assert t._offset(sec, a+n-1) == p+n-1
    return t.data[p:p+n]


def body(f):
    return t.body(f, t.fdes[f]["end"]-f)


def flip(b, off):
    return b[:off]+bytes([b[off] ^ 1])+b[off+1:]


def symbols(directory):
    result = defaultdict(list)
    for path in sorted((Path(directory)/"release/deps").glob("hl_at_probe-*.rcgu.o")):
        o = u.Object(path.read_bytes())
        for j, (_, ty, s, x, n) in enumerate(o.syms):
            if ty in (1, 2) and 0 < s < len(o.sh) and not x and n == len(o.section(s)) and n:
                result[o.symbol(j)].append((o, s))
    return result


def producer(index):
    (name,) = [key for key in index if "16retain_unchecked17h" in key]
    (ref,) = index[name]
    return name, *ref


def dest(f, b, k, add=-4):
    return f+k-add+struct.unpack_from("<i", b, k)[0]


def same(o, s, b):
    return u.same_code(o.section(s), [(k, 4) for k in o.relocations(s)], b)


index = symbols(build)
name, obj, section = producer(index)
_, neg, ns = producer(symbols(control))
assert len(neg.section(ns)) == 822 and all(not same(neg, ns, body(f)) for f in targets)
print("bytes 1.12.2 control", len(neg.section(ns)), digest(neg.section(ns)))
# Check actual dynamic relocation kinds and symbol indices.
dyn = [n for n, _, _ in t._symtab(".dynsym", ".dynstr")]
sec = t.secs[".rela.dyn"]
rela = {}
for a, info, add in struct.iter_unpack("<QQq", raw(sec["address"], sec["size"], ".rela.dyn")):
    assert a not in rela
    rela[a] = info, add


def relative(a):
    kind, ptr = rela[a]
    assert kind == 8
    return ptr


def helper(sym, f, required=True):
    (ref,) = index[sym]
    o, s = ref
    b = o.section(s)
    ok = same(o, s, body(f))
    assert ok == required
    if not ok and len(b) == len(body(f)):
        print("different offsets", hex(f), [i for i, (x, y) in enumerate(zip(b, body(f)))
              if x != y and not any(k <= i < k+4 for k in o.relocations(s))])
    diff = u.differences(o.frame(s, 0), t.frame(f)) if ok else ["body"]
    print("helper", hex(f), len(b), len(body(f)), digest(b), digest(body(f)), diff,
          [(k, hex(dest(f, body(f), k, a))) for k, (_, _, a) in sorted(o.relocations(s).items())] if ok else [])
    return ref


def data(o, s, a, sec=".data.rel.ro"):
    b = o.section(s)
    assert b == raw(a, len(b), sec) and b != raw(a+1, len(b), sec)
    rs = o.relocations(s)
    assert sorted(rs) == [k for k in range(len(b)) if a+k in rela]
    for k, (kind, _, add) in rs.items():
        assert kind == 1 and add == 0
        relative(a+k)
    print("object", hex(a), b.hex(), [(k, hex(relative(a+k))) for k in sorted(rs)])
    return rs


def literal(o, ref, a, n):
    ty, j, add = ref
    _, _, s, x, _ = o.syms[j]
    x += add + (4 if ty == 2 else 0)
    assert ty in (1, 2) and s and x >= 0
    value = raw(a, n, ".rodata")
    assert o.section(s)[x:x+n] == value and raw(a+1, n, ".rodata") != value
    return value


def source(f, sym, o, s, offset, expected):
    src, b = o.section(s), body(f)
    assert sorted(a for a in starts if t.fdes[a]["end"]-a == len(src)
                  and same(o, s, body(a))) == expected
    frame, target = o.frame(s, 0), t.frame(f)
    assert u.cause(frame, target) == ("padding" if f == 0x4315280 else "equal")
    assert frame["lsda"] == target["lsda"]
    print("frame", hex(f), u.cause(frame, target), len(frame["cfa"]), len(target["cfa"]))
    assert not same(o, s, b[:-1]) and not same(o, s, flip(b, 0))
    assert sum(n for _, n, _, _ in md.disasm_lite(b, f)) == len(b)
    fields = []
    for k, (kind, i, add) in sorted(o.relocations(s).items()):
        assert kind in (2, 4, 9) and src[k:k+4] == bytes(4)
        assert add == (-5 if f == insert and k == 573 else -4)
        d = dest(f, b, k, add)
        assert d != dest(f, flip(b, k), k, add)
        fields.append(dict(offset=k, width=4, kind=kind, addend=add, symbol=o.symbol(i),
                           destination=d, raw=b[k:k+4].hex()))
    eq = sum(x == y for x, y in zip(src, b, strict=True))
    rows.append(dict(start=f, end=f+len(b), fde=t.fdes[f]["fde"], symbol=sym,
                     source_offset=offset, source_body_sha256=digest(src), target_body_sha256=digest(b),
                     raw_equal=eq, relocations=fields))
    print("match", hex(f), len(b), eq, len(b)-4*len(fields), t.frame(f)["sites"])
    return {r["offset"]: r["destination"] for r in fields}


# Callsite -> metadata -> callsite, plus the three field names.
site, meta = 0x64efa30, 0x63f6150
site_name = obj.symbol(obj.relocations(section)[181][1])
((so, ss),) = index[site_name]
sr = data(so, ss, site, ".data")
assert sorted(sr) == [0] and relative(site) == meta
((mo, ms),) = index[so.symbol(sr[0][1])]
mr = data(mo, ms, meta)
assert sorted(mr) == [16, 32, 48, 64, 72, 80, 96]
assert relative(meta+64) == site and mo.symbol(mr[64][1]) == site_name
assert struct.unpack_from("<I", mo.section(ms), 12)[0] == 140
for k in (16, 32, 80, 96):
    n = struct.unpack_from("<Q", mo.section(ms), k+8)[0]
    print("metadata", k, literal(mo, mr[k], relative(meta+k), n))
for k in (48, 72):
    ds = mo.syms[mr[k][1]][2]
    a = relative(meta+k)
    refs = data(mo, ds, a)
    if k == 48:
        assert sorted(refs) == [0, 16, 32]
        for j, word in zip(sorted(refs), (b"message", b"path", b"proof")):
            assert literal(mo, refs[j], relative(a+j), len(word)) == word
    else:
        assert sorted(refs) == [24, 32, 40] and a == 0x63f6120

got = {29: (0x64df748, 0x64fee60), 181: (0x64df988, site), 215: (0x64df760, 0x5cffdc0),
       680: (0x64df4a0, 0x635de30), 700: (0x64df988, site), 706: (0x64df768, 0x5d000d0),
       744: (0x64df770, 0x1680bd0), 772: (0x64df4a0, 0x635de30), 821: (0x64df4c0, 0x1680cab)}
blob.extend(obj.section(section))
for f, encoder, simd, string_table, location in zip(
        targets, (0x143ad90, 0x144caa0, 0x4592620, 0x5bd4bb0),
        (0x1435a90, 0x144d890, 0x47358a0, 0x5bd6e90),
        (0x63f4d78, 0x63f5ac0, 0x64857e0, 0x64beae8),
        (0x63f4d20, 0x63f5a68, 0x64857c8, 0x64bea90), strict=True):
    edges = source(f, name, obj, section, 0, targets)
    refs = obj.relocations(section)
    assert len(edges) == 19
    assert all(refs[k][0] == 2 for k in (303, 479, 520, 556, 726, 733))
    assert obj.symbol(refs[181][1]) == obj.symbol(refs[700][1])
    assert "12encode_inner" in obj.symbol(refs[436][1])
    for k, (slot, target) in got.items():
        assert refs[k][0] == 9 and edges[k] == slot and relative(slot) == target
        print("GOT", k, hex(slot), hex(target))
    for k, a in {128: insert, 436: encoder, 653: 0x5d004c0, 815: 0x63f0a50}.items():
        assert refs[k][0] == 4 and edges[k] == a
    for k, value in ((303, b"Retaining proof"), (726, b"FieldSet corrupted (this is a bug)")):
        assert literal(obj, refs[k], edges[k], len(value)) == value
    assert edges[733] == location and edges[556] == string_table
    for k in (479, 520, 556, 733):
        s, off = obj.place(refs[k])
        assert off == -4
        links = data(obj, s, edges[k])
        if k == 733:
            assert sorted(links) == [0] and relative(location) == 0x44f033
            assert struct.unpack_from("<QII", obj.section(s), 8) == (70, 140, 9)
            assert literal(obj, links[0], relative(location), 70).endswith(b"/proof/retainer.rs")
        else:
            assert sorted(links) == ([0, 24] if k == 556 else [24])
            for j, (_, idx, _) in sorted(links.items()):
                method = obj.symbol(idx)
                target = relative(edges[k]+j)
                if k == 556:
                    assert "string..String" in method
                    assert ("drop_in_place" if j == 0 else "6record") in method
                    assert (target == 0x5d000b0) == (j == 24)
                    assert len(body(target)) == (21 if j == 0 else 24)
                helper(method, target)
    enc, es = helper(obj.symbol(refs[436][1]), encoder)
    assert dest(encoder, body(encoder), 144) == simd
    helper(enc.symbol(enc.relocations(es)[144][1]), simd, simd != 0x5bd6e90)
    if f == targets[0]:
        for k in (215, 653, 706, 744, 821):
            helper(obj.symbol(refs[k][1]), got[k][1] if k in got else edges[k], k not in (215, 653))

ins_name = obj.symbol(refs[128][1])
assert "hashbrown" in ins_name and "6insert" in ins_name
((io, sect),) = index[ins_name]
edges = source(insert, ins_name, io, sect, len(blob), [insert])
blob.extend(io.section(sect))
assert edges == {40: 0x1455440, 105: 0x64df9f8, 573: 0x450790, 695: 0x64dfc10,
                 761: 0x63f0a50, 767: 0x64df4c0}
ir = io.relocations(sect)
info, add = rela[edges[105]]
assert (info & 0xffffffff, dyn[info >> 32], add) == (6, "bcmp", 0)
assert io.symbol(ir[105][1]) == "bcmp" and relative(edges[695]) == 0x14536c0
assert relative(edges[767]) == 0x1680cab
assert [ir[k][0] for k in sorted(ir)] == [4, 9, 2, 9, 4, 9]
assert io.section(io.place(ir[573])[0]) == raw(edges[573], 16, ".rodata")
for k, f in ((40, 0x1455440), (695, 0x14536c0)):
    helper(io.symbol(ir[k][1]), f)


def callers():
    text = t.secs[".text"]
    for p in range(0, text["size"]-4, 1 << 20):
        size = min(1 << 20, text["size"]-4-p)
        va, off = text["address"]+p, text["offset"]+p
        ops = np.frombuffer(t.data, dtype="u1", offset=off, count=size)
        disp = np.ndarray((size,), "<i4", t.data, off+1, (1,))
        dests = disp+np.arange(va+5, va+size+5)
        for f in targets:
            for j in np.flatnonzero(((ops == 232) | (ops == 233)) & (dests == f)):
                ip = va+int(j)
                base = starts[bisect.bisect_right(starts, ip)-1]
                if any(a == ip and n == 5 for a, n, _, _ in md.disasm_lite(body(base), base)):
                    yield f, base, ip


# Match all three out-of-line families at the compiler's direct call fields.
incoming = sorted(callers())
assert len(incoming) == 24
for f, base, ip in incoming:
    print("caller", hex(f), hex(base), hex(t.fdes[base]["end"]), hex(ip))
    if f == 0x4315280:
        assert base in (0x430d830, 0x430d990)
        continue
    (ref,) = [(o, s) for vs in index.values() for o, s in vs
              if len(o.section(s)) == len(body(base)) and same(o, s, body(base))
              and ip+1-base in o.relocations(s)
              and o.symbol(o.relocations(s)[ip+1-base][1]) == name]
    assert ref[0].relocations(ref[1])[ip+1-base][0] == 4

print("totals", len(rows), len(blob), sum(r["end"]-r["start"] for r in rows),
      sum(r["raw_equal"] for r in rows), sum(len(r["relocations"]) for r in rows))
p = Path(__file__).resolve().parent.relative_to(Path.cwd())
doc, binary = p/"records.json", p/"bodies.bin"
encoded = (json.dumps(dict(target_sha256=u.SHA256, records=rows), indent=2)+"\n").encode()
if mode == "--record":
    doc.write_bytes(encoded)
    binary.write_bytes(blob)
    sys.exit()
assert encoded == doc.read_bytes() and binary.read_bytes() == blob
reg, windows = load(), []
pins = {str(binary): digest(blob), str(doc): digest(encoded)}
for i, row in enumerate(rows):
    f, end = row["start"], row["end"]
    label = ("hashbrown HashMap::insert from alloy-trie ProofRetainer" if f == insert
             else "alloy-trie ProofRetainer::retain_unchecked")
    w = dict(id=f"node115-retained-proof-{f:x}", target="node115", component="foundation",
             dependency="vendored-crates", start=f, end=end, label=f"{label} at {f:#x}",
             source_kind="Rust 1.95.0 ThinLTO alloy-trie 0.9.5 probe",
             target_body_sha256=row["target_body_sha256"], evidence=str(doc),
             source=dict(path=str(binary), encoding="binary", offset=row["source_offset"],
                         length=end-f, body_sha256=row["source_body_sha256"]),
             boundary_basis="Complete #115 FDE, matching Rust symbol and proof-retention call edges",
             relocations=dict(path=str(doc), pointer=["records", i, "relocations"]))
    hits = [v for v in reg["windows"] if v["target"] == "node115"
            and v["start"] < end and v["end"] > f]
    assert hits == [w] or (mode == "--register" and not hits), hits
    windows.append(w)
if mode == "--register":
    upsert_windows(windows, shard="research/byte-windows/dep-vendored-crates-06.json", evidence=pins)
else:
    assert pins.items() <= reg["evidence_sha256"].items()
