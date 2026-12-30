"""RE-005 #3912 · VoteEthFinalizedWithdrawalAction MessagePack writers."""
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



VOTE = "..VoteEthFinalizedWithdrawalAction$GT$9serialize"
CASES = {0x291ad20: (1089, 933, 0x2bcbbf0, 0x2bcc338), 0x291b3e0: (739, 679, 0x2bce570, 0x2bcecb8)}
HELPERS = {0x25e8bf0, 0x25e9f10, 0x2631270, 0x231e050, 0x26311f0}
GAPS = {0x25e7670: 672, 0x25e7940: 672, 0x25e8750: 1101, 0x25e9c70: 415, 0x2eabb50: 558}
SLOT = 0x64e4d08


def collect(folder):
    fs = objects(folder / "shared")
    other = objects(folder / "wrapped")
    pending, selected, calls = {}, {}, []
    for a, (size, control, parent, pc) in CASES.items():
        (sym,) = [s for s, (_, b, _) in fs.items() if VOTE in s and len(b) == size]
        _, b, fields = fs[sym]
        (caller,) = [s for s, (_, _, f) in fs.items() if "..Action$GT$9serialize" in s
                     and any(r["offset"] == pc+1-parent and ref == ("symbol", sym) for r, ref in f)]
        candidate = fs[caller][1]
        prev = other[sym][1]
        assert len(prev) == control
        calls.append([sym, caller, len(candidate), R.digest(candidate), len(prev), R.digest(prev)])
        selected[a] = ((sym, b, fields), "literals")
        pending[a] = sym
    records, blob = R.records(image, selected, b"")
    details, gaps = [], {}
    for addr, name in list(pending.items()):
        for field, (kind, val) in fs[name][2]:
            if kind != "symbol":
                continue
            dest = image.operand(addr, field["offset"])
            if dest in HELPERS:
                assert pending.setdefault(dest, val) == val
            else:
                dest = 0x2eabb50 if dest == SLOT else dest
                code = fs[val][1]
                assert len(code) == GAPS[dest]
                gaps[hex(dest)] = [len(code), len(image.body(dest)), R.digest(code), R.short(val)]
    for addr, name in pending.items():
        file, b, fields = fs[name]
        (_, raw, _, cie, cfi, lsda), = [x for x in U.object_frames(OBJ.Object(file.read_bytes()), {len(b)})
                                        if x[0] == name]
        assert raw == b and lsda is None
        refs = [[r, kind, R.short(v) if kind == "symbol" else v, image.operand(addr, r["offset"])]
                for r, (kind, v) in fields]
        details.append(dict(start=addr, name=R.short(name), body=None if addr in CASES else b.hex(),
                            source=R.digest(b), target=R.digest(image.body(addr)), refs=refs,
                            cie=cie.hex(), cfi=cfi.hex(),
                            comparison=R.compare(b, image.body(addr), [r for r, _ in fields])))
    return dict(target_sha256=R.SHA, records=records, calls=calls, details=details, gaps=gaps), blob


def check(doc, blob):
    assert doc["target_sha256"] == R.SHA and len(blob) == 1828
    print(R.SHA, R.measure(image, doc["records"], blob))
    frames = U.Frames(D.read_target(D.NODE.read_bytes()))
    section, = [x for x in image.sections if x["name"] == ".rela.dyn"]
    assert [(info, add) for a, info, add in R.rows(image.at(section["address"], section["size"]))
            if a == SLOT] == [(8, 0x2eabb50)]
    rows = {row["start"]: row for row in doc["details"]}
    assert set(rows) == set(CASES) | HELPERS and len(doc["details"]) == 7
    for dest, n in GAPS.items():
        assert doc["gaps"][hex(dest)][:2] == [n, len(image.body(dest))]
        assert n != len(image.body(dest))
    data = {}
    for a, rec, call in zip(CASES, doc["records"], doc["calls"], strict=True):
        size, control, parent, pc = CASES[a]
        assert rec["start"] == a and rec["end"] == a + size == image.ends[a]
        assert image.ends[parent] == parent + 10613 and pc+1-parent == 1865
        assert image.at(pc, 1) == b"\xe8" and image.operand(parent, 1865) == a
        assert VOTE in call[0] and "..Action$GT$9serialize" in call[1]
        assert rec["symbol"] == R.short(call[0]) == rows[a]["name"]
        assert call[2] == 10614 and call[4] == control
        pos = rec["source_offset"]
        b = data[a] = blob[pos:pos+size]
        refs = rows[a]["refs"]
        assert [f for f, *_ in refs] == rec["relocations"]
        assert [[k, v] for _, k, v, _ in refs] == rec["refers"]
        keys = [bytes.fromhex(v) for _, k, v, _ in refs if k == "bytes"]
        if size == 1089:
            assert keys == [b"usd", b"ethTxHash"]
            assert b[202:206] == b"user" and b[334:342] == b"destinat" and b[350:354] == b"tion"
            assert b[484:488] + b[480:481] == b"nonce"
        else:
            assert keys == [b"user", b"destination", b"nonce", b"usd", b"ethTxHash"]
        matched = 0
        for f, k, v, dest in refs:
            pos = f["offset"]
            if k == "bytes":
                assert f["kind"] == 2
                assert not R.refers(image, a, pos, (k, v[:-2] + "00"))
                continue
            assert k == "symbol"
            if dest == SLOT:
                assert f["kind"] == 9 and b[pos-2:pos] == b"\xff\x15"
                dest = 0x2eabb50
            else:
                assert f["kind"] == 4 and b[pos-1] == 0xe8
            if dest in HELPERS:
                assert rows[dest]["name"] == v
                matched += 1
            else:
                assert doc["gaps"][hex(dest)][3] == v
        assert matched == (16 if size == 1089 else 1)
        assert not U.same_text(b[:-1], bytes(size), image.body(a))
        for idx in (0, 202 if size == 1089 else 216, refs[0][0]["offset"]-1, size-1):
            bad = bytearray(b)
            bad[idx] ^= 1
            assert not R.compare(bad, image.body(a), rec["relocations"])["relocation_qualified"]
        print(hex(pc), "->", hex(a), "wrapped", control, "caller 10614 vs 10613, matched sites", matched)
    for a, row in rows.items():
        b = data[a] if a in CASES else bytes.fromhex(row["body"])
        assert len(b) == len(image.body(a)) and R.digest(b) == row["source"]
        assert R.digest(image.body(a)) == row["target"]
        assert U.compare(frames.get(a), frames.read, bytes.fromhex(row["cie"]),
                         bytes.fromhex(row["cfi"]), None) == 0
        fields = []
        for f, k, v, dest in row["refs"]:
            fields.append(f)
            assert image.operand(a, f["offset"]) == dest and f["width"] == 4
            assert R.refers(image, a, f["offset"], (k, v)) is not False
            if a in CASES:
                assert f["addend"] == -4
        result = R.compare(b, image.body(a), fields)
        assert result == row["comparison"] and result["relocation_qualified"]
        print(hex(a), len(b), "raw", result["raw_equal_bytes"], "fixed", result["equal_non_relocation_bytes"])
    print("CIE/CFI matched, no LSDA. Extent, literal, opcode and boundary controls passed.")


def register(records):
    R.REL = HERE.relative_to(R.ROOT).as_posix()
    assert HERE.parent == PACKETS.resolve()
    assert R.register(image, records) == (2, 1828)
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
