"""RE-005 #3912. Recheck the short SettleQuestion2 writer, parent and negative control."""
import argparse
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
BASE = Path("research/work-items/RE-005-i3912-settle-question")
previous = runpy.run_path(str(BASE / "check.py"))
R, U, D, OBJ, objects, TYPE = (previous[k] for k in ("R", "U", "D", "OBJ", "objects", "TYPE"))
A, P = 0x29000d0, 0x2902a60
HEADERS = {0x25e7670, 0x25e7940}
if not __debug__:
    raise SystemExit("assertions required")


def collect(folder):
    fs = objects(folder / "forwarded")
    baseline = objects(folder / "baseline")
    parents = {v for name, (_, _, fields) in fs.items() if "..OutcomeDeployAction$GT$9serialize" in name
               for _, (k, v) in fields if k == "symbol" and "..OutcomeDeployOperation$GT$9serialize" in v}
    (parent, child), = [(p, v) for p in parents if p in fs and len(fs[p][1]) == 2146
                        for f, (k, v) in fs[p][2] if f["offset"] == 724 and k == "symbol" and TYPE in v]
    _, b, fields = fs[child]
    _, old, old_fields = baseline[child]
    assert len(b) == len(old) == 455
    assert [f for f, _ in fields] == [f for f, _ in old_fields]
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
        if dst in HEADERS:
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
    return dict(target_sha256=R.SHA, records=records, witnesses=witnesses, edges=edges,
                baseline=R.digest(old), baseline_comparison=R.compare(old, image.body(A), [f for f, _ in old_fields])), blob


def check(doc, blob):
    assert doc["target_sha256"] == R.SHA and len(blob) == 455
    rec, = doc["records"]
    assert rec["start"] == A and rec["end"] == 0x2900297 and TYPE in rec["symbol"]
    print(R.SHA, R.measure(image, [rec], blob))
    old = (BASE / "bodies.bin").read_bytes()[:455]
    fields = rec["relocations"]
    assert R.digest(old) == doc["baseline"]
    assert R.compare(old, image.body(A), fields) == doc["baseline_comparison"]
    assert doc["baseline_comparison"]["non_relocation_difference_offsets"] == [272, 273]
    assert [j for j in range(455) if old[j] != blob[j]] == [272, 273]
    assert old[268:275].hex() == "41807e0b00741a"
    assert blob[268:275] == image.at(A+268, 7) == bytes.fromhex("41807e0b01751a")
    frames = U.Frames(D.read_target(D.NODE.read_bytes()))
    rows = {row["start"]: row for row in doc["witnesses"]}
    assert len(doc["witnesses"]) == 4 and set(rows) == HEADERS | {P, A}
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
    assert image.ends[P] == 0x29032c2 and image.at(0x2902d33, 1) == b"\xe8"
    assert image.at(image.operand(P, 0x2902d0b-P), 15) == b"settleQuestion2"
    assert "..OutcomeDeployOperation$GT$9serialize" in rows[P]["symbol"]
    assert [(f["kind"], k, v, dest) for f, k, v, dest in rows[P]["operands"] if f["offset"] == 724] == [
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
    assert keys == [b"question", b"outcomeSettlements", b"UnvalidatedCollection", b"nameAndDescription"]
    assert len(calls) == 10 and calls == [e[:3] for e in doc["edges"]]
    for pos, dst, sym, n, m, sha in doc["edges"]:
        assert m == len(image.body(dst))
        if dst in HEADERS:
            assert n == m and rows[dst]["symbol"] == sym and R.digest(bytes.fromhex(rows[dst]["body"])) == sha
        else:
            assert n != m
    for idx in (0, 51, 272, 273, 454):
        bad = bytearray(blob)
        bad[idx] ^= 1
        assert not R.compare(bad, image.body(A), fields)["relocation_qualified"]
    assert not U.same_text(blob[:-1], bytes(455), image.body(A))
    print("CIE and CFI matched, no LSDA. Baseline +272,+273. Literal, truncation and mutation checks passed.")


def register(records):
    R.REL = HERE.relative_to(R.ROOT).as_posix()
    assert HERE.parent == BASE.resolve().parent
    assert R.register(image, records) == (1, 455)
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
