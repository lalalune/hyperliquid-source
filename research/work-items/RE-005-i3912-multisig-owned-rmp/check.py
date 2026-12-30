"""RE-005 #3912 · MultiSigAction, owned MessagePack."""
import argparse
import json
from pathlib import Path
import runpy
import sys

PACKETS = Path("research/work-items")
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKETS / "RE-010-alt-action-serializers"))
import rebuild as R
from byte_windows_io import replace_windows

if not __debug__:
    raise SystemExit("assertions required")
BASE = runpy.run_path(str(PACKETS / "RE-010-node115-error-drop-copies/verify.py"))
U, D, OBJ = BASE["u"], BASE["d"], BASE["last"]


def objects(folder):
    ambiguous = set()
    funcs = {}
    for p in sorted(folder.glob("*.rcgu.o")):
        if p.read_bytes()[:4] != b"\x7fELF":
            continue
        for name, b, f in R.read_object(p)[0]:
            if name in funcs and funcs[name][1:] != (b, f):
                ambiguous.add(name)
            funcs[name] = p, b, f
    return {s: row for s, row in funcs.items() if s not in ambiguous}


CASES = {0x3c26dd0: (1205, 0x36b3f80, 0x79a0cc, 52, 9573)}
TAGS = {52: ("MultiSig", "multiSig")}
TWIN = 0x2d452c0


def resolve(folder, fs):
    # Resolve shared constants against exact object labels before dropping LLVM suffixes.
    names = {v for s, (_, _, refs) in fs.items()
             if any(name + "Action$GT$9serialize" in s for name, _ in TAGS.values())
             or ("serialize_newtype_struct" in s and len(fs[s][1]) == 935)
             for r, (k, v) in refs if r["kind"] == 2 and k == "symbol"}
    data = {}
    for p in sorted(folder.glob("*.rcgu.o")):
        if p.read_bytes()[:4] == b"\x7fELF":
            local = R.read_object(p)[1]
            for name in names & local.keys():
                assert name not in data and local[name][0] == "bytes"
                data[name] = local[name]
    return data


def collect(folder):
    fs = objects(folder / "distinct")
    ctrl = objects(folder / "inline")
    data = resolve(folder / "distinct", fs)
    selected, routes, pending, gaps = {}, [], {}, {}
    for addr, (n, parent, table, idx, offset) in CASES.items():
        suffix = TAGS[idx][0] + "Action$GT$9serialize"
        (s,) = [s for s, (_, b, _) in fs.items() if suffix in s and len(b) == n]
        _, body, fields = fs[s]
        refs = [(r, data[v] if r["kind"] == 2 and k == "symbol" else (k, v))
                for r, (k, v) in fields]
        selected[addr] = ((s, body, refs), "literals")
        pending[addr] = (s, refs)
        (caller, off), = [(a, r["offset"]) for a, (_, _, f) in fs.items()
                          if "..Action$GT$9serialize" in a for r, ref in f if ref == ("symbol", s)]
        _, code, links = fs[caller]
        keys = [[r["offset"], v] for r, (k, v) in links if off-102 < r["offset"] < off and k == "bytes"]
        _, _, control = ctrl[caller]
        (target,) = [v for r, (k, v) in control if k == "symbol" and suffix in v]
        assert ({"offset": 812, "width": 4, "kind": 4, "addend": -4}, ("symbol", caller)) in refs
        routes.append(dict(start=addr, caller=caller, size=len(code), sha256=R.digest(code),
                           child=s, source_block=code[off-102:off+4].hex(), field=off, keys=keys, block=image.at(parent+offset-102, 106).hex(),
                           control=ctrl[target][1].hex()))
        for r, (kind, name) in refs:
            if kind != "symbol":
                continue
            dst = image.operand(addr, r["offset"])
            _, b, f = fs[name]
            info = dict(name=R.short(name), size=len(b), sha256=R.digest(b))
            if len(b) == len(image.body(dst)):
                assert pending.setdefault(dst, (name, f)) == (name, f)
                continue
            assert gaps.setdefault(hex(dst), info) == info
    records, blob = R.records(image, selected, b"")
    details = []
    for addr, (name, rels) in pending.items():
        file, b, _ = fs[name]
        (_, raw, _, cie, cfi, lsda), = [z for z in U.object_frames(OBJ.Object(file.read_bytes()), {len(b)})
                                        if z[0] == name]
        assert raw == b
        rels = [(r, data[v] if k == "symbol" and v in data else (k, v)) for r, (k, v) in rels]
        refs = [[r, k, R.short(v) if k == "symbol" else v, image.operand(addr, r["offset"])]
                for r, (k, v) in rels]
        details.append(dict(start=addr, name=R.short(name), body=None if addr in CASES else b.hex(),
                            source=R.digest(b), target=R.digest(image.body(addr)), operands=refs,
                            cie=cie.hex(), cfi=cfi.hex(), lsda=lsda.hex() if lsda else None,
                            result=R.compare(b, image.body(addr), [r for r, _ in rels])))
    fields = records[0]["relocations"]
    twin = dict(start=TWIN, target=R.digest(image.body(TWIN)),
                destinations=[image.operand(TWIN, r["offset"]) for r in fields],
                result=R.compare(blob, image.body(TWIN), fields))
    return dict(target_sha256=R.SHA, records=records, details=details, gaps=gaps, routes=routes, twin=twin), blob


HELPERS = {0x41c6610, 0x3ee76a0, 0x41a6d10, 0x4200580, 0x422f800, 0x43bd910}
GAPS = {0x36b3f80: (10614, 10621)}


def check(doc, blob):
    assert doc["target_sha256"] == R.SHA and len(blob) == 1205
    print(R.SHA)
    rows = {x["start"]: x for x in doc["details"]}
    assert set(rows) == set(CASES) | HELPERS and len(doc["details"]) == 7
    assert set(doc["gaps"]) == set(map(hex, GAPS))
    for dst, (before, after) in GAPS.items():
        assert doc["gaps"][hex(dst)]["size"] == before and len(image.body(dst)) == after
    bodies = {}
    reached = set()
    for addr, rec, route, control_size in zip(CASES, doc["records"], doc["routes"],
                                               [1229], strict=True):
        n, parent, table, idx, offset = CASES[addr]
        pc = parent + offset - 1
        assert route["start"] == rec["start"] == addr and rec["basis"] == "literals"
        assert rec["end"] == image.ends[addr] == addr+n
        assert image.ends[parent] == parent+10621 and route["size"] == 10614
        assert route["field"] == offset-7 == 9566 and "..Action$GT$9serialize" in route["caller"]
        tag, wire = TAGS[idx]
        assert tag+"Action$GT$9serialize" in route["child"]
        assert R.short(route["child"]) == rec["symbol"] == rows[addr]["name"]
        assert int.from_bytes(image.at(table+idx*4, 4), "little", signed=True)+table == pc-101
        assert bytes.fromhex(route["block"]) == image.at(pc-101, 106)
        assert image.at(pc-101, 4) == b"\x48\x83\xc6\x08" and image.at(pc, 1) == b"\xe8"
        assert image.operand(parent, offset) == addr
        compiled = bytes.fromhex(route["source_block"])
        target = bytes.fromhex(route["block"])
        assert len(compiled) == len(target) == 106
        slots = {i+j for i in (7, 28, 49, 70, 102) for j in range(4)}
        assert all(compiled[i] == target[i] for i in range(106) if i not in slots)
        assert image.operand(parent, route["field"]) != addr
        keys = ("Action", tag, "type", wire)
        assert route["keys"] == [[offset-7-95+21*i, v.encode().hex()] for i, v in enumerate(keys)]
        for off, value in route["keys"]:
            assert R.refers(image, parent, off+7, ("bytes", value))
            assert not R.refers(image, parent, off+7, ("bytes", "00"+value[2:]))
            assert image.at(parent+off+7+14, 4) == (len(value)//2).to_bytes(4, "little")
        pos = rec["source_offset"]
        b = bodies[addr] = blob[pos:pos+n]
        assert R.digest(b) == rec["source_body_sha256"]
        control = bytes.fromhex(route["control"])
        assert len(control) == control_size and control_size != n
        assert not U.same_text(control, bytes(control_size), image.body(addr))
        refs = rows[addr]["operands"]
        assert [f for f, *_ in refs] == rec["relocations"]
        assert [[k, v] for _, k, v, _ in refs] == rec["refers"]
        assert not U.same_text(b[:-1], bytes(n), image.body(addr))
        for i in (0, refs[0][0]["offset"]-1, n-1):
            bad = bytearray(b)
            bad[i] ^= 1
            assert not R.compare(bad, image.body(addr), rec["relocations"])["relocation_qualified"]
        print(hex(parent), "arm", idx, hex(pc), "->", hex(addr), "control", len(control))
    frames = U.Frames(D.read_target(D.NODE.read_bytes()))
    for addr, item in rows.items():
        b = bodies[addr] if addr in CASES else bytes.fromhex(item["body"])
        n = len(b)
        assert image.ends[addr] == addr+n
        assert R.digest(b) == item["source"] and R.digest(image.body(addr)) == item["target"]
        args = [bytes.fromhex(item[k]) if item[k] else None for k in ("cie", "cfi", "lsda")]
        delta = U.compare(frames.get(addr), frames.read, *args)
        assert delta == 0
        refs = item["operands"]
        fields = [f for f, *_ in refs]
        for f, k, v, dest in refs:
            pos = f["offset"]
            assert f["width"] == 4 and f["addend"] == -4 and image.operand(addr, pos) == dest
            if k == "bytes":
                assert f["kind"] == 2 and R.refers(image, addr, pos, (k, v))
                assert not R.refers(image, addr, pos, (k, bytes([int(v[:2], 16)^1]).hex()+v[2:]))
            if addr in CASES and k != "bytes":
                assert k == "symbol" and f["kind"] == 4 and b[pos-1] == 0xe8
                reached.add(dest)
                if dest in GAPS:
                    assert doc["gaps"][hex(dest)]["name"] == v
                else:
                    assert dest in HELPERS and rows[dest]["name"] == v
        result = R.compare(b, image.body(addr), fields)
        assert result == item["result"] and result["relocation_qualified"]
        print(hex(addr), n, "raw", result["raw_equal_bytes"], "fixed", result["equal_non_relocation_bytes"],
              "CFI padding delta", delta, "LSDA bytes", len(args[2] or b""))
    assert reached == HELPERS | GAPS.keys()
    assert image.operand(0x3c26dd0, 812) == 0x36b3f80
    assert image.operand(0x3c26dd0, 691) == 0x4200580 and "MultiSigUser" in rows[0x4200580]["name"]
    assert image.operand(0x3c26dd0, 752) == 0x422f800 and "OuterSigner" in rows[0x422f800]["name"]
    twin = doc["twin"]
    fields = doc["records"][0]["relocations"]
    assert twin["start"] == TWIN and twin["target"] == R.digest(image.body(TWIN))
    assert image.operand(0x2bcbbf0, 9565) == TWIN and image.operand(TWIN, 812) == 0x2bcbbf0
    assert twin["destinations"] == [image.operand(TWIN, r["offset"]) for r in fields]
    assert twin["result"] == R.compare(blob, image.body(TWIN), fields)
    assert twin["result"]["relocation_qualified"]
    assert all(image.operand(TWIN, r["offset"]) != image.operand(0x3c26dd0, r["offset"])
               for r in fields if r["kind"] == 4)
    assert len(image.body(image.operand(TWIN, 109))) == 650
    assert len(image.body(image.operand(0x3c26dd0, 109))) == 532
    print(hex(TWIN), "withheld, different calls, raw", twin["result"]["raw_equal_bytes"])
    print("Caller literals, boundaries, truncation and corruption controls passed.")


def register(records):
    R.REL = HERE.relative_to(R.ROOT).as_posix()
    assert HERE.parent == PACKETS.resolve()
    assert R.register(image, records) == (1, 1205)
    pins = json.loads(Path("research/byte-windows.json").read_text(encoding="utf-8"))["evidence_sha256"]
    for filename in ("comparison.json", "bodies.bin"):
        pins[R.REL + "/" + filename] = R.digest((HERE / filename).read_bytes())
    replace_windows(R.ROOT, {}, pins)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--objects", type=Path)
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--register", action="store_true")
    args = ap.parse_args()
    image = R.Image(R.NODE.read_bytes())
    meta, data = HERE / "comparison.json", HERE / "bodies.bin"
    if args.objects:
        doc, blob = collect(args.objects)
        check(doc, blob)
        if args.write:
            meta.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
            data.write_bytes(blob)
        assert json.loads(meta.read_text(encoding="utf-8")) == doc and data.read_bytes() == blob
    else:
        doc = json.loads(meta.read_text(encoding="utf-8"))
        check(doc, data.read_bytes())
    if args.register:
        register(doc["records"])
