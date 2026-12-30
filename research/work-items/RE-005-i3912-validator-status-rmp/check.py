"""RE-005 #3912 · ValidatorL1StatusAction, owned and borrowed MessagePack."""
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


CASES = {0x2bc9200: (477, 0x2bcbbf0, 0x6095dc, 0x2bcddad),
         0x2bc93e0: (516, 0x2bce570, 0x60974c, 0x2bd072d)}
KEYS = [b"Action", b"ValidatorL1Status", b"type", b"validatorL1Status"]
SLOT = 0x64e4d08
GAPS = {0x25e8bf0: (532, 650), 0x25e8750: (1270, 1184),
        0x231e050: (127, 142), SLOT: (558, 398)}
HELPERS = {0x25e7670, 0x25e7940, 0x231dc90}


def collect(folder):
    fs = objects(folder / "local")
    controls = objects(folder / "original")
    selected, calls, pending, gaps = {}, [], {}, {}
    for addr, (n, parent, table, pc) in CASES.items():
        (sym,) = [s for s, (_, b, _) in fs.items() if "ValidatorL1StatusAction" in s and len(b) == n]
        _, body, fields = fs[sym]
        (caller,) = [s for s, (_, _, f) in fs.items() if "..Action$GT$9serialize" in s
                     and any(r["offset"] == 8638 and ref == ("symbol", sym) for r, ref in f)]
        _, code, refs = fs[caller]
        keys = [[r["offset"], v] for r, (k, v) in refs if k == "bytes" and 8537 < r["offset"] < 8638]
        (old,) = [v for r, (k, v) in controls[caller][2] if k == "symbol" and r["offset"] == 8638]
        assert "ValidatorL1StatusAction" in old
        prev = controls[old][1]
        calls.append(dict(caller=caller, size=len(code), sha256=R.digest(code), child=sym,
                          keys=keys, block=image.at(pc-101, 106).hex(), control=prev.hex()))
        selected[addr] = ((sym, body, fields), parent)
        pending[addr] = sym
        for r, (k, v) in fields:
            if k != "symbol":
                continue
            dst = image.operand(addr, r["offset"])
            if dst in GAPS:
                info = [R.short(v), len(fs[v][1]), R.digest(fs[v][1])]
                assert gaps.setdefault(hex(dst), info) == info
            else:
                assert dst in HELPERS and pending.setdefault(dst, v) == v
    records, blob = R.records(image, selected, b"")
    details = []
    for addr, name in pending.items():
        file, b, rels = fs[name]
        (_, raw, _, cie, cfi, lsda), = [z for z in U.object_frames(OBJ.Object(file.read_bytes()), {len(b)})
                                        if z[0] == name]
        assert raw == b
        refs = [[r, k, R.short(v) if k == "symbol" else v, image.operand(addr, r["offset"])]
                for r, (k, v) in rels]
        details.append(dict(start=addr, name=R.short(name), body=None if addr in CASES else b.hex(),
                            source=R.digest(b), target=R.digest(image.body(addr)), operands=refs,
                            cie=cie.hex(), cfi=cfi.hex(), lsda=lsda.hex() if lsda else None,
                            result=R.compare(b, image.body(addr), [r for r, _ in rels])))
    return dict(target_sha256=R.SHA, records=records, details=details, gaps=gaps, calls=calls), blob


def check(doc, blob):
    assert doc["target_sha256"] == R.SHA and len(blob) == 993
    print(R.SHA)
    section, = [x for x in image.sections if x["name"] == ".rela.dyn"]
    assert [(info, add) for a, info, add in R.rows(image.at(section["address"], section["size"]))
            if a == SLOT] == [(8, 0x2eabb50)]
    for dst, (before, after) in GAPS.items():
        assert doc["gaps"][hex(dst)][1] == before
        assert len(image.body(0x2eabb50 if dst == SLOT else dst)) == after
    rows = {x["start"]: x for x in doc["details"]}
    assert set(rows) == set(CASES) | HELPERS and len(doc["details"]) == 5
    bodies = {}
    for addr, rec, call in zip(CASES, doc["records"], doc["calls"], strict=True):
        n, parent, table, pc = CASES[addr]
        assert rec["start"] == addr and rec["basis"] == parent
        assert rec["end"] == addr+n == image.ends[addr]
        assert image.ends[parent] == parent+10613 and call["size"] == 10614
        assert "..Action$GT$9serialize" in call["caller"] and "ValidatorL1StatusAction" in call["child"]
        assert R.short(call["child"]) == rec["symbol"] == rows[addr]["name"]
        assert int.from_bytes(image.at(table+23*4, 4), "little", signed=True)+table == pc-101
        assert bytes.fromhex(call["block"]) == image.at(pc-101, 106)
        assert image.at(pc-101, 4) == b"\x48\x83\xc6\x08"
        assert image.at(pc, 1) == b"\xe8" and pc+1-parent == 8638 and image.operand(parent, 8638) == addr
        assert call["keys"] == [[8543+21*i, key.hex()] for i, key in enumerate(KEYS)]
        for off, value in call["keys"]:
            assert R.refers(image, parent, off, ("bytes", value))
            assert not R.refers(image, parent, off, ("bytes", "00"+value[2:]))
            assert image.at(parent+off+14, 4) == (len(value)//2).to_bytes(4, "little")
        offset = rec["source_offset"]
        b = bodies[addr] = blob[offset:offset+n]
        assert R.digest(b) == rec["source_body_sha256"]
        control = bytes.fromhex(call["control"])
        pos = 314 if n == 477 else 329
        assert len(control) == n+3 and control[pos:pos+3] == bytes.fromhex("4889d8")
        assert not U.same_text(control, bytes(len(control)), image.body(addr))
        refs = rows[addr]["operands"]
        assert [f for f, *_ in refs] == rec["relocations"]
        assert [[k, v] for _, k, v, _ in refs] == rec["refers"]
        if n == 477:
            assert b[167:171] == bytes.fromhex("c60431a1")
            assert b[187:191] == bytes.fromhex("c6043176")
        else:
            assert any(k == "bytes" and v == "76" and d == 0x60c488 for _, k, v, d in refs)
        assert b.count(bytes.fromhex("be2a000000b914000000")) == 1
        assert not U.same_text(b[:-1], bytes(n), image.body(addr))
        for idx in (0, 18, refs[0][0]["offset"]-1, n-1):
            bad = bytearray(b)
            bad[idx] ^= 1
            assert not R.compare(bad, image.body(addr), rec["relocations"])["relocation_qualified"]
        print(hex(parent), "arm 23", hex(pc), "->", hex(addr), "control", len(control))
    frames = U.Frames(D.read_target(D.NODE.read_bytes()))
    for addr, item in rows.items():
        b = bodies[addr] if addr in CASES else bytes.fromhex(item["body"])
        n = len(b)
        assert image.ends[addr] == addr+n
        assert R.digest(b) == item["source"] and R.digest(image.body(addr)) == item["target"]
        args = [bytes.fromhex(item[k]) if item[k] else None for k in ("cie", "cfi", "lsda")]
        delta = U.compare(frames.get(addr), frames.read, *args)
        refs = item["operands"]
        fields = [f for f, *_ in refs]
        for f, k, v, dest in refs:
            pos = f["offset"]
            assert f["width"] == 4 and f["addend"] == -4
            assert image.operand(addr, pos) == dest
            if k == "bytes":
                assert R.refers(image, addr, pos, (k, v))
                assert not R.refers(image, addr, pos, (k, bytes([int(v[:2], 16)^1]).hex()+v[2:]))

            if addr in CASES:
                if k == "symbol":
                    if dest == SLOT:
                        assert f["kind"] == 9 and b[pos-2:pos] == b"\xff\x15"
                    else:
                        assert f["kind"] == 4 and b[pos-1] == 0xe8
                    if dest in GAPS:
                        assert doc["gaps"][hex(dest)][0] == v
                    else:
                        assert dest in HELPERS and rows[dest]["name"] == v
                else:
                    assert k == "bytes" and f["kind"] == 2
        result = R.compare(b, image.body(addr), fields)
        assert result == item["result"] and result["relocation_qualified"]
        print(hex(addr), n, "raw", result["raw_equal_bytes"], "fixed", result["equal_non_relocation_bytes"],
              "CFI padding delta", delta, "LSDA bytes", len(args[2] or b""))
    print("Caller literals, boundaries, truncation and corruption controls passed.")


def register(records):
    R.REL = HERE.relative_to(R.ROOT).as_posix()
    assert HERE.parent == PACKETS.resolve()
    assert R.register(image, records) == (2, 993)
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
