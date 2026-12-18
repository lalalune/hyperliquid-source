"""RR04. Compare Hyper client read paths, connection setup and their data."""
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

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
labels = {
    0x172b2b0: "Conn::poll_read_head",
    0x172bf50: "Conn::poll_read_keep_alive",
    0x175c220: "Buffered::parse",
    0x2e2ade0: "Buffered::parse",
    0x2e7c100: "ConnectingTcp::new",
    0x2e7db50: "http::connect",
}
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


def data(o, s, a, sec=".data.rel.ro"):
    b = o.section(s)
    assert b == raw(a, len(b), sec) and b != raw(a+1, len(b), sec)
    rs = o.relocations(s)
    assert sorted(rs) == [k for k in range(len(b)) if a+k in rela]
    for k, (kind, _, add) in rs.items():
        assert kind == 1
        assert add == 0 or (sec == ".data.rel.ro" and len(b) == 24)
        relative(a+k)
    print("object", hex(a), b.hex(), [(k, hex(relative(a+k))) for k in sorted(rs)])
    return rs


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
        assert add == -4 or (f == 0x2e7db50 and add == (5 if k == 487 else 12))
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
selected = {}
counts = defaultdict(int)
sites = set()


def choose(f, label):
    candidates = []
    for name, refs in index.items():
        if not all(part in name for part in label.split("::")) or "5hyper" not in name:
            continue
        for o, s in refs:
            if not same(o, s, body(f)):
                continue
            if label == "Buffered::parse":
                method = o.symbol(o.relocations(s)[361][1])
                (pair,) = index[method]
                d = dest(f, body(f), 361)
                assert "poll_read_from_io" in method and len(body(d)) == 969
                if not same(*pair, body(d)):
                    assert len(pair[0].section(pair[1])) == 925
                    print("reject", hex(f), name, method, hex(d), 925, 969)
                    continue
            candidates.append((name, o, s))
    (result,) = candidates
    return result


def event(sym, site):
    if site in sites:
        return
    sites.add(site)
    ((o, s),) = index[sym]
    rs = data(o, s, site, ".data")
    assert sorted(rs) == [0] and len(o.section(s)) == 24
    ((mo, ms),) = index[o.symbol(rs[0][1])]
    meta = relative(site)
    links = data(mo, ms, meta)
    assert len(mo.section(ms)) == 120 and relative(meta+64) == site
    assert mo.symbol(links[64][1]) == sym
    print("cycle", hex(site), hex(meta), sym)


def binding(f, k, o, ref, a):
    kind, i, add = ref
    name = o.symbol(i)
    d = a
    if kind == 9:
        info, value = rela[a]
        if info != 8:
            assert info & 0xffffffff == 6 and dyn[info >> 32] == name and value == 0
            return "import"
        d = relative(a)
    if "__CALLSITE" in name:
        event(name, d)
        return "event"
    if d in t.fdes and kind in (4, 9):
        hits = index.get(name, [])
        if o.syms[i][2]:
            hits = [(o, o.syms[i][2])]
        if len(hits) > 1:
            return "ambiguous"
        if not hits:
            return "no-object"
        ((helper, hs),) = hits
        if not same(helper, hs, body(d)):
            print("held", hex(f), k, hex(d), len(helper.section(hs)), len(body(d)), name)
            return "body-diff"
        return "body-match"
    if kind == 4:
        assert name == "_Unwind_Resume" and d == 0x63f0a50
        return "plt"
    if kind == 2:
        section, start = o.place(ref)
        if not section:
            return "nonlocal"
        b = o.section(section)
        if start == -4 and len(b) == 24 and sorted(o.relocations(section)) == [0]:
            r = data(o, section, d)
            _, j, path_add = r[0]
            _, _, ps, off, _ = o.syms[j]
            size, line, col = struct.unpack_from("<QII", b, 8)
            off += path_add
            path = o.section(ps)[off:off+size]
            ptr = relative(d)
            assert ps and len(path) == size and path == raw(ptr, size, ".rodata")
            assert path != raw(ptr+1, size, ".rodata")
            print("location", hex(f), k, hex(d), hex(ptr), path.decode(), line, col)
            return "location"
        if b and not o.relocations(section) and o.section_name(section).startswith(".rodata"):
            if b == raw(d, len(b), ".rodata"):
                return "literal"
    return "other-data"


for f, label in labels.items():
    sym, o, s = choose(f, label)
    peers = [a for a in labels if labels[a] == label]
    print("candidate", hex(f), sym, o.name, s)
    selected[f] = sym
    offset = len(blob)
    if f != peers[0]:
        offset = next(r["source_offset"] for r in rows if r["start"] == peers[0])
        assert blob[offset:offset+len(body(f))] == o.section(s)
    else:
        blob.extend(o.section(s))
    edges = source(f, sym, o, s, offset, peers)
    for field in rows[-1]["relocations"]:
        k = field["offset"]
        status = binding(f, k, o, o.relocations(s)[k], edges[k])
        field["comparison"] = status
        if field["kind"] == 9 and status != "import":
            field["got_target"] = relative(edges[k])
        counts[status] += 1
    if f == 0x172b2b0:
        assert edges[222] == 0x175c220
        parser = o.symbol(o.relocations(s)[222][1])
    if f == 0x2e7db50:
        assert edges[289] == 0x5c68610
        assert [edges[k] for k in (590, 1443, 1832, 2236)] == [0x64f2d40, 0x64f2d58, 0x64f2d70, 0x64f2d88]
assert parser == selected[0x175c220] == selected[0x2e2ade0]
print("bindings", dict(sorted(counts.items())), "cycles", len(sites))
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
    label = "Hyper fork " + labels[f]
    w = dict(id=f"node115-hyper-read-{f:x}", target="node115", component="foundation",
             dependency="vendored-crates", start=f, end=end, label=f"{label} at {f:#x}",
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
    upsert_windows(windows, shard="research/byte-windows/dep-vendored-crates-06.json", evidence=pins)
else:
    assert pins.items() <= reg["evidence_sha256"].items()
