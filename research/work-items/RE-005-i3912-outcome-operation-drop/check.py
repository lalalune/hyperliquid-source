"""RE-005 #3912. OutcomeDeployOperation cleanup and the enclosing vote arm."""
import argparse
from collections import Counter
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
PACKETS = Path("research/work-items")
shared = runpy.run_path(str(PACKETS / "RE-005-i3912-json-action-readers/check.py"))
R, U, OBJ, frames, image, base = (shared[k] for k in ("R", "U", "OBJ", "frames", "image", "base"))

DROP = 0x26b41f0
VOTE = 0x26b4ca0
CASES = (DROP,)


def collect(root):
    objects = {}
    for path in sorted((root / "input").glob("*.rcgu.o")):
        if path.read_bytes()[:4] != b"\x7fELF":
            continue
        for s, b, f in R.read_object(path)[0]:
            objects.setdefault(s, []).append((path, b, f))

    unit, = [path for s, rows in objects.items() if "drop_in_place" in s and "outcome..OutcomeDeployOperation$GT$17" in s
             for path, b, _ in rows if len(b) == 949]

    def select(token, size):
        name, = [s for s, rows in objects.items() if "drop_in_place" in s and token in s and any(len(x) == size for _, x, _ in rows)]
        (path, b, f), = [row for row in objects[name] if row[0] == unit]
        (_, raw, _, cie, cfi, lsda), = [row for row in U.object_frames(OBJ.Object(path.read_bytes()), {size})
                                       if row[0] == name]
        assert raw == b
        aux = dict(cie=cie.hex(), cfi=cfi.hex(), lsda=lsda.hex() if lsda else None)
        return (name, b, f), aux

    item, frame = select("outcome..OutcomeDeployOperation$GT$17", 949)
    parent, caller = select("vote_global..ValidatorL1VoteAction$GT$17", 82)
    assert parent[2][-1][1] == ("symbol", item[0])
    records, blob = R.records(image, {DROP: (item, "literals"), VOTE: (parent, "literals")}, b"")
    edges = {}
    for q, (kind, v) in item[2]:
        if q["kind"] != 4 or v == "_Unwind_Resume":
            continue
        d = image.operand(DROP, q["offset"])
        (_, x, ops), = [row for row in objects[v] if row[0] == unit] or objects[v]
        row = dict(name=R.short(v), body=x.hex(), fields=[r for r, _ in ops],
                   target=R.digest(image.body(d)), result=R.compare(x, image.body(d), [r for r, _ in ops]))
        assert edges.setdefault(hex(d), row) == row
    return dict(R.pack(records), frame=frame, caller=caller, edges=edges), blob


def check(doc, blob):
    records = R.unpack(doc)
    assert doc["target_sha256"] == R.SHA and [r["start"] for r in records] == [DROP, VOTE]
    assert not R.reused(records) and len(blob) == 1031
    for rec, key, fde in zip(records, ("frame", "caller"), (0x112ef38, 0xd41940), strict=True):
        a = rec["start"]
        fr = frames.get(a)
        aux = doc[key]
        lsda = bytes.fromhex(aux["lsda"]) if aux["lsda"] else None
        assert fr["fde"] == fde and len(lsda or b"") == (88 if a == DROP else 0)
        assert U.compare(fr, frames.read, bytes.fromhex(aux["cie"]), bytes.fromhex(aux["cfi"]), lsda) == 0
        print(hex(a), hex(fde), key, R.measure(image, [rec], blob), "unwind ok")
    rec, vote = records
    assert "OutcomeDeployOperation" in rec["symbol"] and "ValidatorL1VoteAction" in vote["symbol"]
    assert vote["refers"][-1] == ["symbol", rec["symbol"]]
    assert image.operand(VOTE, 42) == 0x5f3478 and vote["refers"][0][1] == [55, 76, 55, 55, 55, 77]
    assert image.operand(VOTE, 72) == 0x64df4a0
    assert image.at(VOTE+77, 1) == b"\xe9" and image.operand(VOTE, 78) == DROP
    assert image.operand(0x46ee610, 78) == 0x46edf20 != DROP
    for parent, site in [(0x26aede0, 0x26af2e2), (0x26b2250, 0x26b234a)]:
        assert parent <= site < image.ends[parent]-4 and image.at(site, 1) in (b"\xe8", b"\xe9")
        assert image.operand(site, 1) == DROP
    table = rec["refers"][0][1]
    assert image.operand(DROP, 55) == 0x5f3448 and len(table) == 12
    assert all(0 <= off < 949 for off in table)
    assert image.at(DROP+30, 16).hex() == "4885c0b808000000480f48c14883f80b"
    assert image.at(DROP+46, 2) == b"\x0f\x87" and image.operand(DROP, 48) == 0x26b446a
    assert not R.refers(image, DROP, 55, ("table", table[::-1]))
    t, b = image.body(DROP), blob[:949]
    rel = rec["relocations"]
    print("dispatch", table, "relocations", Counter(r["kind"] for r in rel))
    calls = Counter()
    for q, (k, name) in zip(rel[1:], rec["refers"][1:], strict=True):
        p = q["offset"]
        assert k == "symbol" and q["addend"] == -4 and q["width"] == 4
        d = image.operand(DROP, p)
        if q["kind"] == 9:
            if name == "_rjem_sdallocx":
                assert d == 0x64df4a0 and image.pointers[d] == 0x635de30
            else:
                assert "panic_in_cleanup" in name and d == 0x64df4c0 and image.pointers[d] == 0x1680cab
            calls["GOT"] += 1
        elif name == "_Unwind_Resume":
            assert d == 0x63f0a50
            calls["PLT"] += 1
        else:
            assert q["kind"] == 4
            edge = doc["edges"][hex(d)]
            x, y = bytes.fromhex(edge["body"]), image.body(d)
            assert edge["name"] == name and edge["target"] == R.digest(y)
            m = R.compare(x, y, edge["fields"])
            assert edge["result"] == m and len(x) == len(y)
            if d in (0x26b3d10, 0x230ff80):
                assert "RegisterTemplateArgs" in name and len(x) == 644
                assert m["non_relocation_difference_offsets"][0] == 68
                calls["different"] += 1
            else:
                assert m["relocation_qualified"]
                calls["qualified"] += 1
            print(p, hex(d), len(x), "fixed differences", len(m["non_relocation_difference_offsets"]))
    print(dict(calls))
    assert calls["qualified"] == 10 and calls["different"] == 4
    assert not U.same_text(b[:-1], bytes(len(t)), t)
    for off in (0, table[0], table[-1], 196, 930):
        bad = bytearray(b)
        bad[off] ^= 1
        assert not R.compare(bad, t, rel)["relocation_qualified"]
    print("extent, dispatch and cleanup controls passed")


def register(doc):
    assert HERE.parent == PACKETS.resolve()
    R.REL = HERE.relative_to(R.ROOT).as_posix()
    R.PREFIX = "node115-aw-outcome-operation-drop-"
    readers = [r for r in R.unpack(doc) if r["start"] in CASES]
    assert R.register(image, readers) == (1, 949)
    pins = json.loads((R.ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))["evidence_sha256"]
    for name in ("bodies.bin", "comparison.json"):
        pins[R.REL + "/" + name] = R.digest((HERE / name).read_bytes())
    base["replace_windows"](R.ROOT, {}, pins)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", type=Path, metavar="BUILD")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--register", action="store_true")
    args = ap.parse_args()
    meta, data = HERE / "comparison.json", HERE / "bodies.bin"
    if args.build:
        doc, blob = collect(args.build)
        check(doc, blob)
        if args.write:
            meta.write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")
            data.write_bytes(blob)
        assert json.loads(meta.read_text(encoding="utf-8")) == doc and data.read_bytes() == blob
    else:
        doc = json.loads(meta.read_text(encoding="utf-8"))
        check(doc, data.read_bytes())
    if args.register:
        register(doc)
