"""RE-002 #3929. Compare the complete writer vtables and their callable edges."""
import bisect
from collections import Counter
from hashlib import sha256
import json
import lzma
from pathlib import Path
import struct
import sys

import capstone
import numpy as np

sys.path.insert(0, "tools")
import unwind_compare_115 as u

if not __debug__:
    raise RuntimeError("assertions required")
assert u.SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
t = u.load_target()
print("Linux x86-64 node #115", u.SHA256)
action, directory, asm_root = sys.argv[1:]
assert action in ("--record", "--register", "--check")
root = Path(directory)
slots = [0, *range(24, 376, 8)]
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def raw(sec, va, n):
    off = t._offset(sec, va)
    return t.data[off:off+n]


def body(f):
    return t.body(f, t.fdes[f]["end"]-f)


def rel(f, k, b):
    return f+k+4+struct.unpack_from("<i", b, k)[0]


def partition(names):
    return [names.index(name) for name in names]


def digest(data):
    return sha256(data).hexdigest()


def flip(data, k):
    return data[:k]+bytes([data[k] ^ 1])+data[k+1:]


def compiled(mode):
    objs = [u.Object(a.read_bytes()) for a in sorted((root/mode).glob("probe.*.rcgu.o"))]
    funcs = {}
    for o in objs:
        for names, s, x, n in o.functions():
            if x == 0 and n == len(o.section(s)):
                for name in names:
                    funcs.setdefault(name, []).append((o, s))
    (o, w), = funcs["writer"]
    ref, = o.relocations(w).values()
    s, off = o.place(ref)
    assert off == -4 and o.section_name(s).startswith(".data.rel.ro")
    table = o.section(s)
    assert len(table) == 376 and struct.unpack_from("<QQ", table, 8) == (24, 8)
    edges = o.relocations(s)
    assert sorted(edges) == slots and all(k == 1 and a == 0 for k, _, a in edges.values())
    names = [o.symbol(edges[j][1]) for j in slots]
    assert "Vec$LT$u8" in names[0] and all("BufMut" in n for n in names[1:])
    assert all(len(funcs[n]) == 1 for n in names)
    print("object", mode, digest(table), len(set(names)), partition(names))
    return table, names, {n: v[0] for n, v in funcs.items() if len(v) == 1}


cases = {m: compiled(m) for m in ("mixed1", "mixed2", "mixed3", "single1")}
table = cases["mixed3"][0]
assert all(b == table for b, _, _ in cases.values())
audit = Path("research/work-items/RE-002-node115-data-objects/objects.tsv.xz")
with lzma.open(audit, "rt") as rows:
    bases = [int(a, 16) for a, size, ty, same, owner in (r.rstrip("\n").split("\t") for r in rows)
             if (size, ty, same) == ("376", "Rust vtable", "0")]
assert len(bases) == 14
# Read actual relocation types and symbol indices, including the two imports.
sec = t.secs[".rela.dyn"]
dyn = [name for name, _, _ in t._symtab(".dynsym", ".dynstr")]
rela = {}
for at, info, add in struct.iter_unpack("<QQq", raw(".rela.dyn", sec["address"], sec["size"])):
    assert at not in rela
    rela[at] = (info, add)


def relative(va):
    info, add = rela[va]
    assert info == 8
    return add


def fields(o, s):
    return [(k, ty, o.symbol(i), a) for k, (ty, i, a) in sorted(o.relocations(s).items())]


def equal(o, s, b):
    return u.same_code(o.section(s), [(k, 4) for k in o.relocations(s)], b)


def compare(o, s, f):
    src, b = o.section(s), body(f)
    assert equal(o, s, b) and not equal(o, s, b[:-1]) and not equal(o, s, flip(b, 0))
    assert not u.differences(o.frame(s, 0), t.frame(f))
    edges = {}
    for k, ty, name, a in fields(o, s):
        assert ty in (2, 4, 9) and a == -4 and src[k:k+4] == bytes(4)
        edges[k] = rel(f, k, b)
        assert rel(f, k, flip(b, k)) != edges[k]
    return edges


def location(o, s, k, va):
    ds, off = o.place(o.relocations(s)[k])
    b = o.section(ds)
    assert off == -4 and len(b) == 24 and list(o.relocations(ds)) == [0]
    ty, i, add = o.relocations(ds)[0]
    _, _, ps, pos, _ = o.syms[i]
    assert ty == 1
    n, line, col = struct.unpack_from("<QII", b, 8)
    text = o.section(ps)[pos+add:pos+add+n]
    target = raw(".data.rel.ro", va, 24)
    tn, tl, tc = struct.unpack_from("<QII", target, 8)
    path = relative(va)
    assert (tl, tc) == (line, col) and (line, col) in ((1609, 25), (1619, 22), (1635, 64))
    assert len(text) == n and text.endswith(b"/bytes-1.11.1/src/buf/buf_mut.rs")
    assert tn == 62 and raw(".rodata", path, tn).endswith(b"/bytes/src/buf/buf_mut.rs")
    assert path == 0x443af6
    return (line, col)


def accepts(b, ptrs, model):
    template, names, funcs = model
    return (b == template and partition(ptrs) == partition(names)
            and all(f in t.fdes and equal(*funcs[n], body(f))
                    for n, f in zip(names, ptrs, strict=True)))


got = {"panic_advance": (0x64df898, 0x161dc50), "panic_does_not_fit": (0x64df890, 0x161dc90),
       "panic_const_sub_overflow": (0x64df848, 0x1681e40),
       "panic_const_add_overflow": (0x64df520, 0x1681da0), "_rjem_sdallocx": (0x64df4a0, 0x635de30)}
helpers, sources, seen, locs = set(), {}, set(), set()
totals = Counter()
for base in bases:
    b = raw(".data.rel.ro", base, 376)
    assert [j for j in range(376) if base+j in rela] == slots
    ptrs = [relative(base+j) for j in slots]
    assert not set(ptrs) & seen
    seen.update(ptrs)
    modes = [m for m, model in cases.items() if accepts(b, ptrs, model)]
    split = base in (0x640cc30, 0x64108b8)
    assert modes == (["mixed1", "mixed2"] if split else ["mixed3"])
    mode = modes[-1]
    _, names, funcs = cases[mode]
    assert not accepts(b[:-1], ptrs, cases[mode])
    assert not accepts(flip(b, 8), ptrs, cases[mode])
    assert not accepts(flip(b, 16), ptrs, cases[mode])
    for i in range(len(ptrs)):
        wrong = ptrs.copy()
        wrong[i] += 1
        assert not accepts(b, wrong, cases[mode])
    # Swap two full alias groups of the same length. Membership and
    # destination counts alone cannot distinguish these 96-byte methods.
    left, right = (ptrs[slots.index(k)] for k in (240, 352))
    assert left != right and len(body(left)) == len(body(right)) == 96
    swapped = [{left: right, right: left}.get(f, f) for f in ptrs]
    assert partition(swapped) == partition(ptrs)
    assert not accepts(b, swapped, cases[mode])
    print("table", hex(base), mode, digest(b), *(hex(v) for v in ptrs))
    reserve = set()
    for f in dict.fromkeys(ptrs):
        name = names[ptrs.index(f)]
        o, s = funcs[name]
        src = o.section(s)
        edges = compare(o, s, f)
        key = digest(src)
        if key not in sources:
            sources[key] = len(sources)
            print("template", sources[key], key, src.hex())
        for k, ty, sym, _ in fields(o, s):
            dest = edges[k]
            if ty == 2:
                coord = location(o, s, k, dest)
                assert dest not in locs
                locs.add(dest)
                print("location", hex(dest), *coord)
            elif ty == 4:
                assert "do_reserve_and_handle" in sym
                reserve.add((dest, sym))
            elif sym in ("memcpy", "memset"):
                info, add = rela[dest]
                assert (info & 0xffffffff, dyn[info >> 32], add) == (6, sym, 0)
            else:
                (slot, target), = [v for token, v in got.items() if token in sym]
                assert dest == slot and relative(slot) == target
                if sym != "_rjem_sdallocx" and target not in helpers:
                    print("helper", hex(target), sym, compare(*funcs[sym], target))
                    helpers.add(target)
        same = sum(x == y for x, y in zip(src, body(f)))
        totals.update(bytes=len(src), raw=same, fields=len(edges), exact=int(src == body(f)))
        print("code", hex(f), hex(t.fdes[f]["end"]), hex(t.fdes[f]["fde"]), sources[key],
              same, name, digest(body(f)), *(f"{k}/{ty}/{body(f)[k:k+4].hex()}/{edges[k]:x}"
                                            for k, ty, _, _ in fields(o, s)))
    (v, sym), = reserve
    matched = [m for m, (_, _, fs) in cases.items() if sym in fs and equal(*fs[sym], body(v))]
    assert matched == (["mixed1"] if v == 0x1437340 else ["mixed2", "mixed3"])
    helper = cases[matched[0]][2][sym]
    print("reserve", hex(v), len(body(v)), matched, compare(*helper, v))
    helpers.add(v)
    totals["joint"] += bool(set(matched) & set(modes))
assert (len(seen), len(locs), len(helpers), totals["joint"]) == (310, 42, 10, 12)
print("totals", len(seen), len(sources), totals)


def references():
    """Scan every .text disp32 with a RIP base at field end, then decode from the FDE."""
    starts = sorted(t.fdes)
    text = t.secs[".text"]
    for p in range(0, text["size"]-3, 1 << 20):
        n = min(1 << 20, text["size"]-3-p)
        va = text["address"]+p
        values = np.ndarray((n,), "<i4", t.data, text["offset"]+p, (1,))
        addresses = values+np.arange(va+4, va+n+4)
        for a in bases:
            for j in np.flatnonzero(addresses == a):
                end = va+int(j)+4
                i = bisect.bisect_right(starts, end-4)
                if not i or t.fdes[starts[i-1]]["end"] < end:
                    continue
                f = starts[i-1]
                insns = list(md.disasm_lite(body(f), f))
                for idx, (ip, size, op, operands) in enumerate(insns):
                    if ip+size != end or "rip" not in operands:
                        continue
                    assert op == "lea" and size == 7
                    call, length, _, arg = next(x for x in insns[idx+1:] if x[2] == "call")
                    assert call-ip <= 42
                    slot = 0
                    if "rip" in arg:
                        slot = rel(f, call+length-f-4, body(f))
                    elif arg == "rbp":
                        assert call == 0x432bad9 and ip == 0x432baaf
                        assert insns[idx+2][:3] == (0x432babb, 7, "mov")
                        assert insns[idx+2][3].startswith("rbp, qword ptr [rip")
                        assert insns[idx+6][2:] == ("mov", "rdx, r15")
                        slot = rel(f, 0x432babe-f, body(f))
                    else:
                        assert arg.startswith("0x")
                    dest = relative(slot) if slot else int(arg, 16)
                    assert dest in t.fdes
                    yield a, f, t.fdes[f]["end"], ip, call, slot, dest


refs = sorted(references())
assert len(refs) == 42 and {r[0] for r in refs} == set(bases)
assert len({r[1] for r in refs}) == 42
for r in refs:
    print("xref", *map(hex, r))
assert (0x64851b8, 0x43140f0, 0x43144d7, 0x4314314, 0x431431b, 0, 0x3ef37d0) in refs


def encoder(case):
    units = [u.Object(a.read_bytes()) for a in sorted((root/case).glob("probe.*.rcgu.o"))]
    funcs = {name: (o, s) for o in units for names, s, x, n in o.functions()
             if x == 0 and n == len(o.section(s)) for name in names}
    name, = [n for n in funcs if "EthereumTxEnvelope" in n and "11encode_2718" in n]
    return name, funcs


f = 0x3ef37d0
symbol, units = encoder("hashes")
o, s = units[symbol]
src = o.section(s)
assert len(src) == 254 and [v for v, row in t.fdes.items() if row["end"]-v == len(src)
                            and equal(o, s, body(v))] == [f]
edges = compare(o, s, f)
assert edges == {27: 0x7bec18, 72: 0x64df960, 118: 0x43292b0, 164: 0x43294b0,
                 204: 0x432a470, 250: 0x43290b0}
assert body(f)[8:11] == bytes.fromhex("4889d3")
for ip, tag in [(0x3ef382b, 4), (0x3ef3859, 2), (0x3ef38af, 1)]:
    assert t.body(ip-5, 8) == b"\xbe"+struct.pack("<I", tag)+bytes.fromhex("ff5348")
    assert relative(0x64851b8+72) == 0x43bdc90
    print("dispatch", hex(ip), tag, hex(relative(0x64851b8+72)))
# Switch entries are PC-relative to the table base. Each source addend includes
# the entry offset, since the relocation itself is relative to its own place.
jsec, delta = o.place(o.relocations(s)[27])
assert delta == -4 and o.section(jsec) == bytes(20)
assert sorted(o.relocations(jsec)) == list(range(0, 20, 4))
for k, (ty, i, add) in sorted(o.relocations(jsec).items()):
    assert ty == 2 and o.syms[i][2:4] == (s, 0)
    ip = f+add-k
    enc = raw(".rodata", edges[27]+k, 4)
    assert edges[27]+struct.unpack("<i", enc)[0] == ip
    assert edges[27]+struct.unpack("<i", flip(enc, 0))[0] != ip
    print("case", k//4, add, enc.hex(), hex(ip))
routes = {
    72: ("TxLegacy", 0x14323d0, 28, 483, 0x14328c0, 0x1432060),
    118: ("TxEip7702", 0x43292b0, 28, 411, 0x1428d10, 0x1428460),
    164: ("TxEip1559", 0x43294b0, 28, 411, 0x142dc20, 0x142d420),
    204: ("TxEip4844", 0x432a470, 43, 424, 0x142b800, 0x142aee0),
    250: ("TxEip2930", 0x43290b0, 28, 411, 0x14301f0, 0x142faa0),
}
records = []
for k, ty, name, add in fields(o, s):
    records.append(dict(offset=k, width=4, kind=ty, symbol=name, addend=add,
                        raw=body(f)[k:k+4].hex(), destination=edges[k]))
    if k == 27:
        continue
    tag, target, lk, fk, length_fn, fields_fn = routes[k]
    assert (relative(edges[k]) if ty == 9 else edges[k]) == target
    co, cs = units[name]
    typed = [n for _, _, n, _ in fields(co, cs) if "rlp_encoded_fields_length" in n
             or "rlp_encode_fields" in n]
    assert len(typed) == 2 and all(tag in n for n in typed)
    for pos, addr in [(lk, length_fn), (fk, fields_fn)]:
        assert body(target)[pos-2:pos] == b"\xff\x15"
        assert relative(rel(target, pos, body(target))) == addr
    assert len(co.section(cs)) != len(body(target))
    print("tail", k, tag, hex(target), len(co.section(cs)), len(body(target)),
          hex(length_fn), hex(fields_fn), *typed)
other, negative = encoder("extra")
no, ns = negative[other]
assert len(no.section(ns)) == 260 and not equal(no, ns, body(f))
print("extra", len(no.section(ns)), digest(no.section(ns)))
same = sum(x == y for x, y in zip(src, body(f)))
print("envelope", symbol, hex(f), digest(src), digest(body(f)), same, len(src)-4*len(edges))

# Check a second, independent instantiation of the full table, this time
# reached through the Header list loop in the compiled proof function.
def ommers(case):
    objs = [u.Object(a.read_bytes()) for a in sorted((Path(asm_root)/case).glob("probe.*.rcgu.o"))]
    methods = {nm: (obj, sec) for obj in objs for ns, sec, x, n in obj.functions()
               if x == 0 and n == len(obj.section(sec)) for nm in ns}
    name, = [n for n in methods if "calculate_ommers_root" in n]
    return objs, methods, name


objs, methods, omname = ommers("asm")
om, os = methods[omname]
of = 0x432b940
code = om.section(os)
assert len(code) == 585 and [v for v in t.fdes if t.fdes[v]["end"]-v == 585
                            and equal(om, os, body(v))] == [of]
frame = om.frame(os, 0)
assert u.cause(frame, t.frame(of)) == "padding"
assert frame["cfa"] == t.frame(of)["cfa"] + bytes(4)
assert frame["sites"] == t.frame(of)["sites"] and len(frame["sites"]) == 9
print("ommers unwind", frame["cfa"].hex(), frame["lsda"].hex(), frame["sites"])
places = [0x14268e0, 0x43bd910, 0x457d90, 0x457d80, 0x43bd910, 0x64df508, 0x64851b8,
          0x64df888, 0x467f040, 0x43bd910, 0x63f46c8, 0x64df520, 0x6487dc8, 0x64df520,
          0x64df4a0, 0x63f0a50]
orefs = []
for (k, ty, name, add), dest in zip(fields(om, os), places, strict=True):
    assert ty in (2, 4, 9) and add == (12 if k == 210 else -4)
    assert code[k:k+4] == bytes(4) and rel(of, k, body(of)) == dest
    assert rel(of, k, flip(body(of), k)) != dest
    orefs.append(dict(offset=k, width=4, kind=ty, symbol=name, addend=add,
                      raw=body(of)[k:k+4].hex(), destination=dest))
assert not equal(om, os, body(of)[:-1]) and not equal(om, os, flip(body(of), 0))
constant, shift = om.place(om.relocations(os)[210])
assert shift == 12 and om.place(om.relocations(os)[221]) == (constant, -4)
assert om.section(constant) == raw(".rodata", 0x457d80, 32)
stub = raw(".plt", 0x63f0a50, 6)
assert stub[:2] == bytes.fromhex("ff25") and rel(0x63f0a50, 2, stub) == 0x64ee178
plt = t.secs[".rela.plt"]
imports = {at: (info & 0xffffffff, dyn[info >> 32], a)
           for at, info, a in struct.iter_unpack("<QQq", raw(".rela.plt", plt["address"], plt["size"]))}
assert imports[0x64ee178] == (7, "_Unwind_Resume", 0)
assert om.symbol(om.relocations(os)[581][1]) == "_Unwind_Resume"
assert relative(0x64df888) == 0x1427910
assert relative(0x64df520) == 0x1681da0 and relative(0x64df4a0) == 0x635de30
for k, address in [(84, 0x14268e0), (172, 0x43bd910), (382, 0x1427910), (524, 0x1681da0)]:
    nm = om.symbol(om.relocations(os)[k][1])
    print("ommers helper", hex(address), nm, compare(*methods[nm], address))
nm = om.symbol(om.relocations(os)[456][1])
hc, hs = methods[nm]
assert "keccak256" in nm and len(hc.section(hs)) == 175 and len(body(0x467f040)) == 405
print("hash gap", nm, digest(hc.section(hs)), digest(body(0x467f040)))
for k, addr, suffix, lines in [(518, 0x63f46c8, b"/src/block/header.rs", (452, 455)),
                               (533, 0x6487dc8, b"/src/encode.rs", (443, 409))]:
    nm = om.symbol(om.relocations(os)[k][1])
    c, ds = om, om.place(om.relocations(os)[k])[0]
    if not ds:
        (c, ds), = [(obj, idx) for obj in objs for i, (_, _, idx, _, n) in enumerate(obj.syms)
                    if idx and n == 24 and obj.symbol(i) == nm]
    _, size, line, col = struct.unpack("<QQII", c.section(ds))
    (pos, (ty, i, add)), = c.relocations(ds).items()
    assert pos == 0 and ty == 1
    _, _, ps, start, _ = c.syms[i]
    assert c.section(ps)[start+add:start+add+size].endswith(suffix)
    _, count, actual, column = struct.unpack("<QQII", raw(".data.rel.ro", addr, 24))
    assert raw(".rodata", relative(addr), count).endswith(suffix)
    assert (line, actual) == lines and col == column == 9
    print("location gap", hex(addr), suffix.decode(), line, actual, column)
vs, shift = om.place(om.relocations(os)[370])
assert shift == -4 and sorted(om.relocations(vs)) == slots
assert all(ty == 1 and add == 0 for ty, _, add in om.relocations(vs).values())
names = [om.symbol(om.relocations(vs)[k][1]) for k in slots]
ptrs = [relative(0x64851b8+k) for k in slots]
assert accepts(raw(".data.rel.ro", 0x64851b8, 376), ptrs, (om.section(vs), names, methods))
for i, v in enumerate(ptrs):
    if ptrs.index(v) == i:
        compare(*methods[names[i]], v)
_, default, control = ommers("default")
co, cs = default[control]
assert len(co.section(cs)) == 614 and not equal(co, cs, body(of))
print("default", len(co.section(cs)), digest(co.section(cs)))
oeq = sum(x == y for x, y in zip(code, body(of)))
print("ommers", omname, hex(of), digest(code), digest(body(of)), oeq, len(code)-4*len(orefs))

from vaults_registry_i3925 import load, upsert_windows

p = Path(__file__).resolve().parent.relative_to(Path.cwd())
doc, blob = p/"records.json", p/"bodies.bin"
end = f+len(src)
row = dict(start=f, end=end, fde=t.fdes[f]["fde"], symbol=symbol, source_offset=0,
           source_body_sha256=digest(src), target_body_sha256=digest(body(f)),
           raw_equal=same, relocations=records)
other_row = dict(start=of, end=of+len(code), fde=t.fdes[of]["fde"], symbol=omname,
                 source_offset=len(src), source_body_sha256=digest(code),
                 target_body_sha256=digest(body(of)), raw_equal=oeq, relocations=orefs)
encoded = (json.dumps(dict(target_sha256=u.SHA256, records=[row, other_row]), indent=2)+"\n").encode()
if action == "--record":
    blob.write_bytes(src+code)
    doc.write_bytes(encoded)
    sys.exit()
assert blob.read_bytes() == src+code and doc.read_bytes() == encoded
pins = {str(blob): digest(src+code), str(doc): digest(encoded)}
window = dict(id="node115-alloy-envelope-3ef37d0", target="node115", component="foundation",
              dependency="vendored-crates", start=f, end=end,
              label="alloy-consensus EthereumTxEnvelope<TxEip4844> Encodable2718::encode_2718",
              target_body_sha256=digest(body(f)), evidence=str(doc),
              source_kind="Rust 1.95.0 ThinLTO alloy-consensus 2.1.1",
              source=dict(path=str(blob), encoding="binary", offset=0, length=len(src),
                          body_sha256=digest(src)),
              boundary_basis="Complete #115 FDE, five-way transaction switch and BufMut caller",
              relocations=dict(path=str(doc), pointer=["records", 0, "relocations"]))
ommer_window = dict(window, id="node115-alloy-ommers-432b940", start=of, end=of+len(code),
                    label="alloy-consensus calculate_ommers_root<Header>",
                    target_body_sha256=digest(body(of)),
                    source=dict(path=str(blob), encoding="binary", offset=len(src),
                                length=len(code), body_sha256=digest(code)),
                    boundary_basis="Complete #115 FDE, Header payload length and BufMut loop",
                    relocations=dict(path=str(doc), pointer=["records", 1, "relocations"]))
registry = load()
ohits = [w for w in registry["windows"] if w["target"] == "node115"
         and w["start"] < of+len(code) and w["end"] > of]
assert ohits == [ommer_window] or (action == "--register" and not ohits), ohits
hits = [w for w in registry["windows"] if w["target"] == "node115" and w["start"] < end and w["end"] > f]
assert hits == [window] or (action == "--register" and not hits), hits
if action == "--register":
    upsert_windows([window, ommer_window], shard="research/byte-windows/dep-vendored-crates-06.json", evidence=pins)
else:
    assert pins.items() <= registry["evidence_sha256"].items()
