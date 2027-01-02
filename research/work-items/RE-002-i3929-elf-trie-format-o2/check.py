"""RE-002 #3929. Check two reference-depth Debug methods behind the 0x7cb3a7 pair."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, "tools")
import unwind_compare_115 as u
from vaults_registry_i3925 import load, upsert_windows

if not __debug__:
    raise RuntimeError("assertions required")
assert u.SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
t = u.load_target()
print("node #115", u.SHA256)
mode, directory = sys.argv[1:]
assert mode in ("--record", "--register", "--check")
packet = Path(__file__).resolve().parent.relative_to(Path.cwd())
doc, blob = packet/"records.json", packet/"bodies.bin"
rows, data = [], bytearray()


def sha(b):
    return sha256(b).hexdigest()


def symbol(o, part):
    (names, s, x, n), = [r for r in o.functions() if part in r[0][0]]
    assert x == 0 and len(o.section(s)) == n
    return names[0], s


def body(f):
    return t.body(f, t.fdes[f]["end"]-f)


def equals(o, s, raw):
    return u.same_code(o.section(s), [(k, 4) for k in sorted(o.relocations(s))], raw)


def qualify(f, b, raw, rel):
    return u.same_code(b, [(r["offset"], 4) for r in rel], raw) and all(
        f+k+4+struct.unpack_from("<i", raw, k)[0] == r["destination"]
        for r in rel for k in [r["offset"]])


for case, depth, table, f in [("one", 1, 0x648d4d8, 0x43507a0), ("two", 2, 0x648d578, 0x4350cb0)]:
    raw = body(f)
    p = t._offset(".data.rel.ro", table)
    assert t.data[p:p+32] == struct.pack("<4Q", 0, 8, 8, 0)
    assert [k for k in range(32) if table+k in t.slots] == [24]
    assert t.slots[table+24] == hex(f)
    print("method", hex(table), t.data[p:p+32].hex(), hex(f), hex(f+len(raw)), sha(raw))
    for level in (3, 2):
        path, = sorted((Path(directory)/f"{case}{level}").glob("probe.path.*.rcgu.o"))
        o = u.Object(path.read_bytes())
        name, s = symbol(o, "Debug")
        helper, h = symbol(o, "LowerHex")
        b, hx = o.section(s), o.section(h)
        assert len(hx) == 428
        changes = [i for i, (x, y) in enumerate(zip(hx, body(0x43be570)))
                   if x != y and not any(k <= i < k+4 for k in o.relocations(h))]
        print("trial", case, level, len(b), sha(b), "helper", sha(hx), "outside differences", changes)
        assert (not changes) == (level == 3)
        if level == 3:
            assert len(b)+6 == len(raw) and not equals(o, s, raw)
            continue
        assert len(raw) == len(b) and not u.differences(o.frame(s, 0), t.frame(f))
        assert [a for a, r in t.fdes.items() if r["end"]-a == len(b) and equals(o, s, body(a))] == [f]
        edges = sorted(o.relocations(s).items())
        assert [x[1][0] for x in edges] == [2, 2, 9, 2]
        assert o.symbol(edges[0][1][1]) == helper and "fmt5write" in o.symbol(edges[2][1][1])
        assert t.slots[0x64df6f0] == "0x1680500"
        rel = []
        for (k, (kind, i, add)), dest in zip(edges, (0x43be570, 0x7cb3b2, 0x64df6f0, 0x7cb3a7), strict=True):
            assert add == -4
            field = dict(offset=k, width=4, kind=kind, addend=add, symbol=o.symbol(i),
                         destination=dest, raw=raw[k:k+4].hex())
            if dest in (0x7cb3a7, 0x7cb3b2):
                literal = o.section(o.syms[i][2])
                at = t._offset(".rodata", dest)
                assert len(literal) == (11 if dest == 0x7cb3a7 else 21)
                assert o.syms[i][3] == 0 and literal == t.data[at:at+len(literal)]
                field["literal"] = literal.hex()
            rel.append(field)
        assert qualify(f, b, raw, rel) and not qualify(f, b, raw[:-1], rel)
        for off in [0]+[r["offset"] for r in rel]:
            assert not qualify(f, b, raw[:off]+bytes([raw[off]^1])+raw[off+1:], rel)
        eq = sum(x == y for x, y in zip(b, raw))
        print("match", hex(f), name, len(b), eq, len(b)-16, "six controls rejected")
        rows.append(dict(start=f, end=f+len(b), fde=t.fdes[f]["fde"], slot=table+24,
                         source_offset=len(data), source_body_sha256=sha(b), symbol=name,
                         target_body_sha256=sha(raw), raw_equal=eq, relocations=rel))
        data.extend(b)

encoded = (json.dumps(dict(target_sha256=u.SHA256, records=rows), indent=2)+"\n").encode()
if mode == "--record":
    blob.write_bytes(data)
    doc.write_bytes(encoded)
    sys.exit()
assert doc.read_bytes() == encoded and blob.read_bytes() == data
reg, windows = load(), []
pins = {str(blob):sha(data), str(doc):sha(encoded)}
for idx, row in enumerate(rows):
    start, end = row["start"], row["end"]
    w = dict(id=f"node115-trie-debug-{start:x}", target="node115", component="foundation",
             dependency="rust-core", start=start, end=end,
             label=f"Debug for {'&'*(idx+1)}nybbles::Nibbles at {start:#x} (opt-level 2 probe)",
             target_body_sha256=row["target_body_sha256"], evidence=str(doc),
             source_kind="Rust 1.95.0 ThinLTO core reference Debug",
             source=dict(path=str(blob), encoding="binary", offset=row["source_offset"],
                         length=end-start, body_sha256=row["source_body_sha256"]),
             boundary_basis="Complete #115 FDE, relocated method slot and full Debug symbol",
             relocations=dict(path=str(doc), pointer=["records",idx,"relocations"]))
    hits = [v for v in reg["windows"] if v["target"] == "node115"
            and v["start"] < end and v["end"] > start]
    assert hits == [w] or (mode == "--register" and not hits), hits
    windows.append(w)
if mode == "--register":
    upsert_windows(windows, shard="research/byte-windows/dep-rust-core-02.json", evidence=pins)
else:
    assert pins.items() <= reg["evidence_sha256"].items()
