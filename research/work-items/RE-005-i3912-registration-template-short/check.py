"""RE-005 #3912. Recheck the short registerTemplate writer, parent and negative control."""
import argparse
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
BASE = Path("research/work-items/RE-005-i3912-registration-template")
previous = runpy.run_path(str(BASE / "check.py"))
R, U, D, OBJ, objects, TYPE = (previous[k] for k in ("R", "U", "D", "OBJ", "objects", "TYPE"))
A, P = 0x2900d90, 0x2902a60
HELPERS = {0x2276370}
if not __debug__:
    raise SystemExit("assertions required")


def collect(folder):
    fs = objects(folder / "both")
    baseline = objects(folder / "hint")
    parents = {v for name, (_, _, fields) in fs.items() if "..OutcomeDeployAction$GT$9serialize" in name
               for _, (k, v) in fields if k == "symbol" and "..OutcomeDeployOperation$GT$9serialize" in v}
    (parent, child), = [(p, v) for p in parents if p in fs and len(fs[p][1]) == 2146
                        for f, (k, v) in fs[p][2] if f["offset"] == 810 and k == "symbol" and TYPE in v]
    _, b, fields = fs[child]
    _, control, _ = baseline[child]
    assert len(control) == 1162 and len(b) == 1023
    old = (BASE / "bodies.bin").read_bytes()[:1023]
    (shared,) = [v for r, (k, v) in fields if k == "symbol" and r["kind"] == 2]
    assert shared.startswith("anon.")
    definitions = []
    for file in sorted((folder / "both").glob("*.rcgu.o")):
        if file.read_bytes()[:4] == b"\x7fELF":
            symbols = R.read_object(file)[1]
            if shared in symbols:
                definitions.append(symbols[shared])
    (definition,) = definitions
    assert definition == ("bytes", b"UnvalidatedCollection".hex())
    fields = [(r, definition if ref == ("symbol", shared) else ref) for r, ref in fields]
    fs[child] = fs[child][0], b, fields
    (sib,) = [v for r, (k, v) in fs[parent][2] if k == "symbol" and r["offset"] == 724]
    assert "..SettleQuestion2$GT$9serialize" in sib
    assert fs[sib][1] == (BASE.parent / "RE-005-i3912-settle-question-short/bodies.bin").read_bytes()
    records, blob = R.records(image, {A: ((child, b, fields), "literals")}, b"")
    names = {P: parent, A: child}
    edges = []
    for field, (kind, val) in fields:
        if kind != "symbol":
            continue
        off = field["offset"]
        dst = image.operand(A, off)
        code = fs[val][1]
        edges.append([off, dst, R.short(val), len(code), len(image.body(dst)), R.digest(code)])
        if dst in HELPERS:
            assert names.setdefault(dst, val) == val
    witnesses = []
    for a, name in names.items():
        path, body, refs = fs[name]
        (_, raw, _, cie, cfi, lsda), = [x for x in U.object_frames(OBJ.Object(path.read_bytes()), {len(body)})
                                        if x[0] == name]
        assert raw == body and lsda is None
        data = [[f, k, R.short(v) if k == "symbol" else v, image.operand(a, f["offset"])]
                for f, (k, v) in refs]
        witnesses.append(dict(start=a, symbol=R.short(name), body=body.hex() if a != A else None,
                              cie=cie.hex(), cfi=cfi.hex(), operands=data, target=R.digest(image.body(a)),
                              comparison=R.compare(body, image.body(a), [f for f, _ in refs])))
    seq = fs[names[0x2276370]][2][1][1][1]
    inner = fs[seq][1]
    return dict(control=[len(control), R.digest(control)], shared=shared.split(".llvm.")[0],
                sibling=R.short(sib), inner=[len(inner), R.digest(inner)], target_sha256=R.SHA, records=records, witnesses=witnesses, edges=edges,
                baseline=R.digest(old), baseline_comparison=R.compare(old, image.body(A), [f for f, _ in fields])), blob


def check(doc, blob):
    assert doc["target_sha256"] == R.SHA and len(blob) == 1023
    rec, = doc["records"]
    assert rec["start"] == A and rec["end"] == 0x290118f and TYPE in rec["symbol"]
    print(R.SHA, R.measure(image, [rec], blob))
    old = (BASE / "bodies.bin").read_bytes()[:1023]
    fields = rec["relocations"]
    assert R.digest(old) == doc["baseline"]
    assert R.compare(old, image.body(A), fields) == doc["baseline_comparison"]
    assert doc["baseline_comparison"]["non_relocation_difference_offsets"] == [289, 290]
    assert [j for j in range(1023) if old[j] != blob[j]] == [289, 290]
    assert old[285:292].hex() == "41807f0b00741e"
    assert blob[285:292] == image.at(A+285, 7) == bytes.fromhex("41807f0b01751e")
    frames = U.Frames(D.read_target(D.NODE.read_bytes()))
    rows = {row["start"]: row for row in doc["witnesses"]}
    assert len(doc["witnesses"]) == 3 and set(rows) == HELPERS | {P, A}
    for a, row in rows.items():
        b = blob if a == A else bytes.fromhex(row["body"])
        assert len(b) == image.ends[a] - a and R.digest(image.body(a)) == row["target"]
        assert U.compare(frames.get(a), frames.read, bytes.fromhex(row["cie"]),
                         bytes.fromhex(row["cfi"]), None) == 0
        for f, k, v, dest in row["operands"]:
            assert image.operand(a, f["offset"]) == dest
            assert R.refers(image, a, f["offset"], (k, v)) is not False
        result = R.compare(b, image.body(a), [r[0] for r in row["operands"]])
        assert result == row["comparison"] and result["relocation_qualified"]
        print(hex(a), len(b), "raw", result["raw_equal_bytes"], "fixed", result["equal_non_relocation_bytes"])
    assert image.ends[P] == 0x29032c2 and image.at(0x2902d89, 1) == b"\xe8"
    assert image.at(image.operand(P, 0x2902d61-P), 16) == b"registerTemplate"
    assert "..OutcomeDeployOperation$GT$9serialize" in rows[P]["symbol"]
    assert [(f["kind"], k, v, dest) for f, k, v, dest in rows[P]["operands"] if f["offset"] == 810] == [
        (4, "symbol", rec["symbol"], A)]
    refs = rows[A]["operands"]
    assert rows[A]["symbol"] == rec["symbol"]
    assert fields == [r[0] for r in refs] and rec["refers"] == [r[1:3] for r in refs]
    keys, calls = [], []
    for f, k, v, dest in refs:
        pos = f["offset"]
        assert f["width"] == 4 and f["addend"] == -4
        if k == "bytes":
            assert f["kind"] == 2 and R.refers(image, A, pos, (k, v))
            assert not R.refers(image, A, pos, (k, v[:-2] + "00"))
            keys.append(bytes.fromhex(v))
        else:
            assert k == "symbol" and f["kind"] == 4 and blob[pos-1] == 0xe8
            calls.append([pos, dest, v])
    assert keys == [b"id", b"role", b"question", b"nameAndDescription", b"keywordToHint",
                    b"UnvalidatedCollection", b"standaloneOutcome", b"questionOutcome",
                    b"sideNames", b"SideMap", b"parent"]
    assert doc["control"][0] == 1162 and doc["shared"].startswith("anon.")
    assert [(v, d) for f, k, v, d in rows[P]["operands"] if f["offset"] == 724] == [(doc["sibling"], 0x29000d0)]
    literal, seq = rows[0x2276370]["operands"]
    assert literal[1:3] == ["bytes", b"expected tuple".hex()]
    assert seq[1] == "symbol" and "collect_seq" in seq[2] and seq[3] == 0x225afb0
    assert doc["inner"][0] == 1006
    print("control", doc["control"][0], "collect_seq", doc["inner"][0], "vs", len(image.body(seq[3])))
    assert len(calls) == 24 and calls == [e[:3] for e in doc["edges"]]
    for pos, dst, sym, n, m, sha in doc["edges"]:
        assert m == len(image.body(dst))
        if dst in HELPERS:
            assert n == m and rows[dst]["symbol"] == sym and R.digest(bytes.fromhex(rows[dst]["body"])) == sha
        else:
            assert n != m
    for idx in (0, 51, 289, 290, 1022):
        bad = bytearray(blob)
        bad[idx] ^= 1
        assert not R.compare(bad, image.body(A), fields)["relocation_qualified"]
    assert not U.same_text(blob[:-1], bytes(1023), image.body(A))
    print("CIE and CFI matched, no LSDA. Baseline +289,+290. Literal, truncation and mutation checks passed.")


def register(records):
    R.REL = HERE.relative_to(R.ROOT).as_posix()
    assert HERE.parent == BASE.resolve().parent
    assert R.register(image, records) == (1, 1023)
    pins = json.loads(Path("research/byte-windows.json").read_text(encoding="utf-8"))["evidence_sha256"]
    for filename in ("comparison.json", "bodies.bin"):
        pins[R.REL + "/" + filename] = R.digest((HERE / filename).read_bytes())
    previous["replace_windows"](R.ROOT, {}, pins)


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
