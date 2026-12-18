"""RR04. Compare the Config Arc clone and its Location across codegen units."""
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

import bisect
import numpy as np
import capstone

sys.path.insert(0, "tools")
import unwind_compare_115 as u
from vaults_registry_i3925 import load, upsert_windows

if not __debug__:
    raise RuntimeError("assertions required")
assert u.SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
t = u.load_target()
mode, build = sys.argv[1:]
assert mode in ("--record", "--check", "--register")
print("Linux AMD64 node #115", u.SHA256)
starts = sorted(t.fdes)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
labels = {0x15c2b10: "Arc::clone_from_ref_in for Hyper fork HttpConnector Config"}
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
    for path in sorted((Path(directory)/"release/deps").glob("hl_hf_probe-*.rcgu.o")):
        content = path.read_bytes()
        if content[:4] != b"\x7fELF":
            continue
        o = u.Object(content)
        o.name = path.name
        for j, (_, ty, s, x, n) in enumerate(o.syms):
            if ty in (1, 2) and 0 < s < len(o.sh) and not x and n == len(o.section(s)) and n:
                result[o.symbol(j)].append((o, s))
    return result


def dest(f, b, k, add=-4):
    return f+k-add+struct.unpack_from("<i", b, k)[0]


def same(o, s, b):
    return u.same_code(o.section(s), [(k, 4) for k in sorted(o.relocations(s))], b)


# Check actual dynamic relocation kinds and symbol indices.
sec = t.secs[".rela.dyn"]
rela = {}
for a, info, add in struct.iter_unpack("<QQq", raw(sec["address"], sec["size"], ".rela.dyn")):
    assert a not in rela
    rela[a] = info, add


def relative(a):
    kind, ptr = rela[a]
    assert kind == 8
    return ptr


def source(f, sym, o, s, offset, expected):
    src, b = o.section(s), body(f)
    assert sorted(a for a in starts if t.fdes[a]["end"]-a == len(src)
                  and same(o, s, body(a))) == expected
    frame, target = o.frame(s, 0), t.frame(f)
    assert u.cause(frame, target) == "equal"
    assert frame["lsda"] == target["lsda"]
    print("frame", hex(f), u.cause(frame, target), len(frame["cfa"]), len(target["cfa"]))
    assert not same(o, s, b[:-1]) and not same(o, s, flip(b, 0))
    assert sum(n for _, n, _, _ in md.disasm_lite(b, f)) == len(b)
    fields = []
    for k, (kind, i, add) in sorted(o.relocations(s).items()):
        assert kind in (2, 4, 9) and src[k:k+4] == bytes(4)
        assert add == -4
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


index = symbols(Path(build)/"client")
f = 0x15c2b10
candidates = [(name, obj, sec) for name, refs in index.items() if "17clone_from_ref_in" in name
              for obj, sec in refs if same(obj, sec, body(f))]
((name, o, s),) = candidates
print("source", name, o.name, s)
blob.extend(o.section(s))
edges = source(f, name, o, s, 0, [f])
assert edges == {27: 0x64df480, 215: 0x153ea90, 447: 0x64df490, 454: 0x63fd998,
                 460: 0x64df830, 475: 0x15b9680, 483: 0x63f0a50, 489: 0x64df4c0}
rels = o.relocations(s)


def symbol(k):
    return o.symbol(rels[k][1])


assert symbol(483) == "_Unwind_Resume" and rels[483][0] == 4
for k, target, tag in ((27, 0x6355830, "_rjem_malloc"), (447, 0x141e251, "handle_alloc_error"),
                       (460, 0x1680c10, "unwrap_failed"), (489, 0x1680cab, "panic_in_cleanup")):
    assert rels[k][0] == 9 and tag in symbol(k) and relative(edges[k]) == target
    print("GOT", k, symbol(k), hex(edges[k]), hex(target))
for k, tag in ((215, "clone_subtree"), (475, "UniqueArcUninit$LT$hyper..client..connect..http..Config")):
    assert rels[k][0] == 4 and tag in symbol(k)
    ((other, h),) = index[symbol(k)]
    callee = edges[k]
    assert same(other, h, body(callee))
    assert u.cause(other.frame(h, 0), t.frame(callee)) == "equal"
    fields = sorted(other.relocations(h))
    assert all(other.relocations(h)[j][0] in (2, 4, 9) for j in fields)
    print("helper", k, hex(callee), symbol(k), len(body(callee)), digest(other.section(h)),
          u.cause(other.frame(h, 0), t.frame(callee)), fields)

assert rels[454][0] == 2 and o.place(rels[454]) == (0, -4)
((holder, section),) = index[symbol(454)]
a = edges[454]
loc = holder.section(section)
assert holder != o and len(loc) == 24 and loc == raw(a, 24) and loc != raw(a+1, 24)
assert sorted(holder.relocations(section)) == [0] == [i for i in range(24) if a+i in rela]
kind, i, add = holder.relocations(section)[0]
_, _, ps, at, _ = holder.syms[i]
assert kind == 1 and ps
assert struct.unpack("<QQII", loc) == (0, 90, 306, 46)
path = holder.section(ps)[at+add:at+add+90]
assert path == b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/map.rs"
assert relative(a) == 0x4449e9 and path == raw(relative(a), 90, ".rodata")
print("Location", hex(a), loc.hex(), holder.name, section, hex(relative(a)), path.decode())

# Search .text for direct E8 calls. Re-decode from the FDE start and verify
# the three instructions around each call, including the old Arc release.
text = t.secs[".text"]
incoming = []
for p in range(0, text["size"]-4, 1 << 20):
    n = min(1 << 20, text["size"]-4-p)
    va = text["address"]+p
    d = np.ndarray((n,), "<i4", t.data, text["offset"]+p+1, (1,))
    for j in np.flatnonzero(d+np.arange(va+5, va+n+5) == f):
        ip = va+int(j)
        if t.body(ip, 1) != b"\xe8":
            continue
        start = starts[bisect.bisect_right(starts, ip)-1]
        ins = list(md.disasm_lite(body(start), start))
        for idx, (pc, size, op, arg) in enumerate(ins):
            if pc != ip or size != 5 or op != "call":
                continue
            ops = [(op, args) for _, _, op, args in ins[idx-1:idx+3]]
            assert ops[0] == ("lea", "rdi, [rbx + 0x10]") and ops[1] == ("call", hex(f))
            assert ops[2][0] == "mov" and ops[2][1].endswith(", rax")
            assert ops[3] == ("lock dec", "qword ptr [rbx]")
            print("caller", hex(start), hex(t.fdes[start]["end"]), hex(ip),
                  t.body(ip-4, 16).hex(), ops)
            incoming.append(ip)
assert incoming == [0x158d161, 0x15ae71a]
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
    label = labels[f]
    w = dict(id=f"node115-http-arc-{f:x}", target="node115", component="foundation",
             dependency="rust-alloc", start=f, end=end, label=f"{label} at {f:#x}",
             source_kind="Rust 1.95.0 ThinLTO patched Hyper 0.14.16 probe",
             target_body_sha256=row["target_body_sha256"], evidence=str(doc),
             source=dict(path=str(binary), encoding="binary", offset=row["source_offset"],
                         length=end-f, body_sha256=row["source_body_sha256"]),
             boundary_basis="Complete #115 FDE, matching Rust symbol and client data edges",
             relocations=dict(path=str(doc), pointer=["records", i, "relocations"]))
    hits = [v for v in reg["windows"] if v["target"] == "node115"
            and v["start"] < end and v["end"] > f]
    assert hits == [w] or (mode == "--register" and not hits), hits
    windows.append(w)
if mode == "--register":
    upsert_windows(windows, shard="research/byte-windows/dep-rust-alloc-02.json", evidence=pins)
else:
    assert pins.items() <= reg["evidence_sha256"].items()
