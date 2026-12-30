"""RE-005 #3912. Compare ValidatorL1VoteAction's buffered serializers."""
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
CASES = {0x290f3d0: (0x2bcbbf0, 0x2bcd60a, 323), 0x2912e50: (0x2bce570, 0x2bcff8a, 458)}
TYPE = "ValidatorL1VoteAction"
FIELDS = ["token", "technicalStaker", "treasuryStaker", "treasuryEvmAddress", "evmRebalanceContract"]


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


def collect(folder):
    fs = objects(folder / "value")
    orig = objects(folder / "deps" / R.TRIPLE / "release/deps")
    controls = sorted({R.digest(b) for s, (_, b, f) in orig.items() if TYPE in s and len(b) == 2169
                       and any(r["offset"] == 1481 and k == "bytes" and bytes.fromhex(v) == b"Unvalidated"
                               for r, (k, v) in f)})
    assert controls
    frames = U.Frames(D.read_target(D.NODE.read_bytes()))
    selected, info = {}, []
    for s, (obj, b, f) in fs.items():
        if TYPE not in s or len(b) != 2157:
            continue
        labels = {r["offset"]: v for r, (k, v) in f if k == "symbol"}
        a, = [va for va, (_, _, size) in CASES.items() if len(fs[labels[116]][1]) == size]
        assert a not in selected
        selected[a] = (s, b, f), "literals"
        caller, = [(name, len(code), r["offset"]) for name, (_, code, rels) in fs.items()
                   for r, ref in rels if tuple(ref) == ("symbol", s)]
        assert "..Action$GT$9serialize" in caller[0] and caller[1:] == (10571, 6619)
        (_, raw, _, cie, code, lsda), = [x for x in U.object_frames(OBJ.Object(obj.read_bytes()), {2157})
                                         if x[0] == s]
        assert raw == b and len(lsda) == 144 and U.compare(frames.get(a), frames.read, cie, code, lsda) == 0
        edges = []
        for p, name in labels.items():
            dst = image.operand(a, p)
            x, fields = fs.get(name, (None, b"", []))[1:]
            n = image.ends.get(dst, dst) - dst
            match = None
            if x and n == len(x) and all(r["kind"] in (2, 4, 9) for r, _ in fields):
                match = R.compare(x, image.body(dst), [r for r, _ in fields])["relocation_qualified"]
            edges.append([p, hex(dst), R.short(name), len(x), n, match])
        info.append(dict(start=a, caller=R.short(caller[0]), edges=edges, cie=cie.hex(),
                         code=code.hex(), lsda=lsda.hex(), target=R.digest(image.body(a)),
                         result=R.compare(b, image.body(a), [r for r, _ in f])))
    assert selected.keys() == CASES.keys()
    records, blob = R.records(image, selected, b"")
    return dict(target_sha256=R.SHA, records=records, controls=controls,
                details=sorted(info, key=lambda x: x["start"])), blob


def check(doc, blob):
    records = doc["records"]
    assert doc["target_sha256"] == R.SHA and len(blob) == 2157
    assert [r["start"] for r in records] == list(CASES) and R.reused(records) == {0x2912e50}
    print(R.SHA, R.measure(image, records, blob))
    frames = U.Frames(D.read_target(D.NODE.read_bytes()))
    for row, detail in zip(records, doc["details"], strict=True):
        a = row["start"]
        parent, pc, size = CASES[a]
        assert parent <= pc < image.ends[parent] - 4 and len(image.body(parent)) == 10613
        assert image.at(pc, 1) == b"\xe8" and image.operand(parent, pc+1-parent) == a
        assert a == detail["start"] and detail["target"] == R.digest(image.body(a))
        assert TYPE in row["symbol"] and row["source_offset"] == 0
        assert U.compare(frames.get(a), frames.read, *(bytes.fromhex(detail[k])
                         for k in ("cie", "code", "lsda"))) == 0
        fields = row["relocations"]
        assert len(fields) == 60 and all(f["kind"] in (2, 4, 9) and f["width"] == 4
                                         and f["addend"] == -4 for f in fields)
        result = R.compare(blob, image.body(a), fields)
        assert result == detail["result"] and result["equal_non_relocation_bytes"] == 1917
        labels = {}
        literals = []
        for f, (kind, value) in zip(fields, row["refers"], strict=True):
            p = f["offset"]
            if kind == "symbol":
                labels[p] = value
            elif kind == "bytes":
                literals.append(bytes.fromhex(value).decode())
            else:
                assert kind == "table" and p == 63 and len(value) == 7
                for j in (0, 6):
                    bad = value.copy()
                    bad[j] ^= 1
                    assert not R.refers(image, a, p, ("table", bad))
        assert literals == [s for key in "DGCPQOE" for s in (TYPE, key)] + FIELDS
        assert [e[0] for e in detail["edges"]] == list(labels)
        for p, address, label, source, dest, match in detail["edges"]:
            dst = image.operand(a, p)
            assert hex(dst) == address and labels[p] == label and image.ends.get(dst, dst) == dst + dest
            if p == 116:
                assert source == size
            if p == 1487:
                assert (dst, source, dest) == (0x25d4db0, 44, 250) and "write_token" in label
        assert image.at(a + 1474, 4) == b"\x49\x8b\x76\x08"
        masked = {f["offset"] + j for f in fields for j in range(4)}
        for pos in (0, 1474, 1486, max(set(range(len(blob))) - masked)):
            bad = bytearray(blob)
            bad[pos] ^= 1
            assert not R.compare(bad, image.body(a), fields)["relocation_qualified"]
        print(hex(pc), "->", hex(a), "raw", result["raw_equal_bytes"], "fixed 1917 LSDA 144",
              "helper sites matching outside relocations", sum(e[-1] is True for e in detail["edges"]))
    print("2169 control", doc["controls"], "code and table mutations rejected")


def register(records):
    R.REL = HERE.relative_to(R.ROOT).as_posix()
    assert HERE.parent == PACKETS.resolve()
    assert R.register(image, records) == (2, 4314)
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
