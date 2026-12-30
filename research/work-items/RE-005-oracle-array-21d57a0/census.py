"""RE-005 #3912. Bind both buffered two-price array visitors to node #115."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
basis = runpy.run_path("research/work-items/RE-005-action-hip3-drop-21d9490/census.py")
R, U, OBJ, frames, image = (basis[k] for k in ("R", "U", "OBJ", "frames", "image"))
WINDOW_PREFIX = "node115-aw-oracle-array-"
CASES = {
    # length, tuple length, LSDA length, outer reader, call, adapter, option, invalid length/type
    0x21d57a0: (727, 752, 72, 0x2685030, 0x268519f, 0x2125e30, 0x2009c20, 0x2cf1300, 0x21df140),
    0x21d5a80: (1060, 1058, 76, 0x2682720, 0x268288d, 0x21264e0, 0x200cd60, 0x17fbb40, 0x21df0a0),
}
TABLES = {0x64277c8: (0x26a1640, 0, 1), 0x642c100: (0x5c4ef80, 8, 8)}
CHAIN = {
    0x2009c20: (0x211eb80, [85, 129]),
    0x211eb80: (0x200df20, [84, 138, 186]),
    0x200cd60: (0x2121af0, [90, 127]),
    0x2121af0: (0x2121060, [47, 93]),
    0x2121060: (0x200e0c0, [47, 93]),
}
SLOTS = {0x64df4a0: ("_rjem_sdallocx", 0x635de30), 0x64df4c0: ("panic_in_cleanup", 0x1680cab)}


def objects(folder):
    funcs = {}
    for p in sorted(folder.glob("*.rcgu.o")):
        if p.read_bytes()[:4] != b"\x7fELF":
            continue
        for s, b, ops in R.read_object(p)[0]:
            funcs.setdefault(s, []).append((p, b, ops))
    return funcs


def vtables(path, sym):
    obj = OBJ.Object(path.read_bytes())
    name, = [obj.sections[i]["name"] for s, i, _, _ in obj.functions if s == sym]
    for off, kind, table, add in obj.relocations(name):
        if kind == 2:
            assert add == -4
            (idx, typ, fmt, plus), = obj.relocations(table)
            assert (idx, typ, plus) == (24, 1, 0) and "Expected" in fmt
            yield off, obj.data[table], fmt


def pick(funcs, size):
    s, = [s for s, vals in funcs.items() if "SetGlobalOracleKindMap" in s and "visit_newtype_struct" in s
          and len(vals[0][1]) == size]
    return s


def collect(d):
    funcs, control = objects(d/"driver"), objects(d/"tuple")
    chosen, cache, negatives, tables = {}, {}, {}, {}

    def add(a, sym):
        (p, b, ops), = funcs[sym]
        if a in chosen:
            assert chosen[a][0][0] == sym
        chosen[a] = ((sym, b, ops), "visitor" if a in CASES else "support")
        cache[a] = p

    for a, (n, bad, _, _, _, wrapper, *_) in CASES.items():
        sym = pick(funcs, n)
        add(a, sym)
        parent, = [s for s, vals in funcs.items() if "deserialize_newtype_struct" in s
                   and any(ref == ("symbol", sym) for q, ref in vals[0][2])]
        add(wrapper, parent)
        for q, (k, v) in chosen[a][0][2]:
            if q["kind"] == 4 and v != "_Unwind_Resume":
                assert k == "symbol"
                add(image.operand(a, q["offset"]), v)
        for off, data, fmt in vtables(cache[a], sym):
            table = image.operand(a, off)
            add(TABLES[table][0], fmt)
            assert tables.setdefault(hex(table), data.hex()) == data.hex()
        wrong = pick(control, bad)
        (path, text, _), = control[wrong]
        _, _, fmt = next(vtables(path, wrong))
        (_, fmt_text, refs), = control[fmt]
        (q, (k, literal)), = refs
        assert k == "bytes" and q["offset"] == 14
        negatives[hex(a)] = dict(text=text.hex(), fmt=fmt_text.hex(), literal=literal)
    # Preserve the complete mangled name for each hop until after matching.
    for src, (dst, offsets) in CHAIN.items():
        refs = [(q["offset"], sym) for q, (k, sym) in chosen[src][0][2]
                if k == "symbol" and "deserialize_" in sym and q["kind"] == 4]
        assert [off for off, _ in refs] == offsets
        for _, name in refs:
            add(dst, name)
    isolated = objects(d/"isolated")
    misses = {}
    for a, (size, _, _, _, _, _, option, _, _) in CASES.items():
        (_, body, ops), = isolated[pick(isolated, size)]
        assert body == chosen[a][0][1]
        names = {sym for _, (k, sym) in ops if k == "symbol" and "deserialize_option" in sym}
        name, = names
        (_, body, ops), = isolated[name]
        assert body == chosen[option][0][1]
        name, = {sym for _, (k, sym) in ops if k == "symbol" and "deserialize_newtype_struct" in sym}
        (_, body, _), = isolated[name]
        misses[hex(option)] = body.hex()
    records, blob = R.records(image, chosen, b"")
    for row in records:
        a = row["start"]
        name, text, _ = chosen[a][0]
        assert len(text) == len(image.body(a)), hex(a)
        row.update(target_body_sha256=R.digest(image.body(a)), fde=frames.get(a)["fde"],
                   comparison=R.compare(text, image.body(a), row["relocations"]))
        if a in CASES:
            obj = OBJ.Object(cache[a].read_bytes())
            (_, code, _, cie, cfi, lsda), = [r for r in U.object_frames(obj, {len(text)}) if r[0] == name]
            assert text == code
            row.update(cie=cie.hex(), cfi=cfi.hex(), lsda=lsda.hex())
    return blob, dict(target_sha256=R.SHA, records=records, tables=tables, tuple_control=negatives, isolated=misses)


def verify(blob, doc):
    assert R.digest(R.NODE.read_bytes()) == doc["target_sha256"] == R.SHA
    print("RE-005 #3912 node #115", R.SHA)
    rows = {r["start"]: r for r in doc["records"]}
    assert len(rows) == len(doc["records"]) == 19
    for a, r in rows.items():
        t = image.body(a)
        assert image.ends[a] == r["end"] and r["fde"] == frames.get(a)["fde"]
        b = blob[r["source_offset"]:r["source_offset"]+len(t)]
        assert R.digest(b) == r["source_body_sha256"] and R.digest(t) == r["target_body_sha256"]
        rel = r["relocations"]
        c = R.compare(b, t, rel)
        assert c == r["comparison"] and c["relocation_qualified"], hex(a)
        print(hex(a), hex(r["fde"]), r["basis"], len(t), c["raw_equal_bytes"], "raw",
              c["equal_non_relocation_bytes"], "fixed", len(rel), "RELA", r["symbol"])
        if a in (0x26a1640, 0x5c4ef80):
            for q, (kind, v) in zip(rel, r["refers"], strict=True):
                if kind == "bytes":
                    literal = bytes.fromhex(v)
                    addr = image.operand(a, q["offset"])
                    assert image.at(addr, len(literal)) == literal
                    print("fmt", hex(addr), literal)
                    if a == 0x26a1640:
                        assert literal == b"an array of length 2" and q["offset"] == 14
    for src, (dst, offsets) in CHAIN.items():
        r = rows[src]
        edges = [q["offset"] for q, (kind, v) in zip(r["relocations"], r["refers"], strict=True)
                 if kind == "symbol" and "deserialize_" in v and q["kind"] == 4 and v == rows[dst]["symbol"]]
        assert edges == offsets and all(image.operand(src, off) == dst for off in edges)
        print("nested", hex(src), edges, hex(dst))
    for src, size in [(0x2009c20, 270), (0x200cd60, 358)]:
        dst = CHAIN[src][0]
        assert len(bytes.fromhex(doc["isolated"][hex(src)])) == size != len(image.body(dst))
        print("isolated", hex(dst), size, "vs", len(image.body(dst)))
    for key, raw in doc["tables"].items():
        table = int(key, 16)
        fmt, size, align = TABLES[table]
        assert bytes.fromhex(raw) == image.at(table, 32) == struct.pack("<4Q", 0, size, align, 0)
        assert image.pointers[table+24] == fmt and "Expected" in rows[fmt]["symbol"]
        print("Expected table", key, "size", size, "alignment", align, "fmt", hex(fmt))
    assert set(map(lambda s: int(s, 16), doc["tables"])) == set(TABLES)
    for a, (n, bad, ls, outer, site, adapter, option, length, invalid) in CASES.items():
        r = rows[a]
        assert outer <= site-7 < site+5 <= image.ends[outer]
        assert image.at(site-7, 3) == b"\x48\x8d\x15" and image.operand(site-7, 3) == 0x5f178d
        assert image.at(0x5f178d, 22) == b"SetGlobalOracleKindMap"
        assert image.at(site, 1) == b"\xe8" and image.operand(site, 1) == adapter
        parent = rows[adapter]
        calls = [q["offset"] for q, ref in zip(parent["relocations"], parent["refers"], strict=True)
                 if ref == ["symbol", r["symbol"]]]
        assert calls == [44, 70] and all(image.operand(adapter, off) == a for off in calls)
        print("SetGlobalOracleKindMap", hex(outer), hex(site), hex(adapter), calls, hex(a))
        t = image.body(a)
        rel = r["relocations"]
        b = blob[r["source_offset"]:r["source_offset"]+n]
        assert len(t) == n and len(rel) == 20
        cie, cfi, lsda = (bytes.fromhex(r[k]) for k in ("cie", "cfi", "lsda"))
        assert len(lsda) == ls and U.compare(frames.get(a), frames.read, cie, cfi, lsda) == 0
        print("CIE CFI equal, LSDA equal", ls)
        expected = [0x64277c8, length, 0x282a5e0, option, 0x64277c8, length, 0x64df4a0, option,
                    0x282a5e0, 0x64277c8, invalid, 0x642c100, length, 0x21d6d70, 0x21d6d70,
                    0x63f0a50, 0x64df4a0, 0x282a5e0, 0x63f0a50, 0x64df4c0]
        for q, (k, v), dst in zip(rel, r["refers"], expected, strict=True):
            off = q["offset"]
            typ = 2 if dst in TABLES else 9 if dst in SLOTS else 4
            assert q == dict(offset=off, kind=typ, width=4, addend=-4)
            assert b[off:off+4] == bytes(4) and image.operand(a, off) == dst
            if dst in TABLES:
                assert k == "data"
            elif dst in SLOTS:
                needle, ptr = SLOTS[dst]
                assert needle in v and image.pointers[dst] == ptr
            else:
                assert k == "symbol" and v == ("_Unwind_Resume" if dst == 0x63f0a50 else rows[dst]["symbol"])
            print(off, typ, hex(dst))
        neg = doc["tuple_control"][hex(a)]
        assert len(bytes.fromhex(neg["text"])) == bad != n and bytes.fromhex(neg["literal"]) == b"a tuple of size 2"
        assert not R.compare(bytes([b[0]^1])+b[1:], t, rel)["relocation_qualified"]
        assert not U.same_text(b[:-1], bytes(n), t)
        off = rel[3]["offset"]
        wrong = 0x200cd60 if option == 0x2009c20 else 0x2009c20
        swap = t[:off]+struct.pack("<i", wrong-a-off-4)+t[off+4:]
        assert R.compare(b, swap, rel)["relocation_qualified"]
        assert a+off+4+struct.unpack_from("<i", swap, off)[0] != option
        print("tuple", bad, "vs", n, "wrong formatter, truncation, opcode and masked option swap rejected")


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(R.ROOT).as_posix()
    data, evidence = path + "/bodies.bin", path + "/census.json"
    windows = []
    for i, r in enumerate(records):
        a = r["start"]
        if a not in CASES:
            continue
        assert r["comparison"]["relocation_qualified"]
        label = "JSON" if a == 0x21d57a0 else "MessagePack"
        windows.append(dict(id=WINDOW_PREFIX+f"{a:x}", component="action-wire", target="node115",
            label=f"SetGlobalOracleKindMap buffered array visitor, {label} error ({a:#x})",
            start=a, end=r["end"], target_body_sha256=r["target_body_sha256"], evidence=evidence,
            source=dict(path=data, encoding="binary", offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
            source_kind="independent Rust serde derive for the named two-price array",
            boundary_basis=f"Complete node #115 FDE {r['fde']:#x}, CIE, CFI and LSDA. Named newtype adapter {CASES[a][5]:#x} calls twice. Expected formatter selects an array of length 2.",
            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    assert len(windows) == 2
    return dict(windows=windows, evidence_sha256={data: bodies_sha, evidence: census_sha})
if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--builds", type=Path, nargs=2)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit("assertions required")
    body, meta = HERE / "bodies.bin", HERE / "census.json"
    if args.builds:
        a, b = args.builds
        assert a.resolve() != b.resolve()
        blob, doc = collect(a)
        assert (blob, doc) == collect(b)
        if args.write:
            body.write_bytes(blob)
            meta.write_text(json.dumps(doc, indent=1)+"\n", encoding="utf-8")
        assert (blob, doc) == (body.read_bytes(), json.loads(meta.read_text(encoding="utf-8")))
    verify(body.read_bytes(), json.loads(meta.read_text(encoding="utf-8")))
