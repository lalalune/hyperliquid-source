"""RE-005 #3912. Compare the OutcomeSettlement writers and their immediate callers."""
import argparse
import json
from pathlib import Path
import runpy
import sys


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


PACKETS = Path("research/work-items")
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKETS / "RE-010-alt-action-serializers"))
import rebuild as R
from byte_windows_io import replace_windows

if not __debug__:
    raise SystemExit("assertions required")
BASE = runpy.run_path(str(PACKETS / "RE-010-node115-error-drop-copies/verify.py"))
U, D, OBJ = BASE["u"], BASE["d"], BASE["last"]
CASES = {0x28ff740: (870, 0x2901c80, 0x2901f69), 0x28ffab0: (534, 0x2902a60, 0x2902cdd)}
TYPE = "..OutcomeSettlement$GT$9serialize"


def collect(folder):
    fs = objects(folder / "value")
    control = objects(folder / "tuple")
    frames = U.Frames(D.read_target(D.NODE.read_bytes()))
    selected, info = {}, []
    for a, (size, parent, pc) in CASES.items():
        # Keep only direct OutcomeDeployAction routes, excluding nested map copies.
        parents = {v for s, (_, _, f) in fs.items() if "..OutcomeDeployAction$GT$9serialize" in s
                   for _, (k, v) in f if k == "symbol" and "..OutcomeDeployOperation$GT$9serialize" in v}
        paths = [(p, v) for p in parents if p in fs and len(fs[p][1]) == len(image.body(parent))
                 for r, (k, v) in fs[p][2] if k == "symbol" and TYPE in v and r["offset"] == pc+1-parent]
        (p, s), = paths
        obj, b, f = fs[s]
        assert len(b) == size
        _, plain, original = control[s]
        assert len(plain) == {870: 854, 534: 518}[size]
        assert not any(k == "bytes" and bytes.fromhex(v) == b"SideMap" for _, (k, v) in original)
        selected[a] = (s, b, f), "literals"
        parent_obj, code, fields = fs[p]
        result = R.compare(code, image.body(parent), [q for q, _ in fields])
        assert result["relocation_qualified"]
        assert _strict_all(R.refers(image, parent, q["offset"], ref) is not False for q, ref in fields)
        unwind = []
        for addr, file, name, body in [(parent, parent_obj, p, code), (a, obj, s, b)]:
            (_, raw, _, cie, cfi, lsda), = [x for x in U.object_frames(OBJ.Object(file.read_bytes()), {len(body)})
                                            if x[0] == name]
            assert raw == body and lsda is None
            assert U.compare(frames.get(addr), frames.read, cie, cfi, lsda) == 0
            unwind.append([addr, cie.hex(), cfi.hex()])
        edges = []
        for field, (kind, name) in f:
            if kind != "symbol":
                continue
            pos = field["offset"]
            dst = image.operand(a, pos)
            _, x, rel = fs[name]
            n = image.ends[dst] - dst
            match = len(x) == n and R.compare(x, image.body(dst), [r for r, _ in rel])["relocation_qualified"]
            edges.append([pos, hex(dst), R.short(name), len(x), n, match])
        info.append(dict(start=a, tuple_control=[len(plain), R.digest(plain)], caller=p, caller_sha256=R.digest(code), caller_raw=result["raw_equal_bytes"],
                         symbol=s, edges=edges, unwind=unwind, target=R.digest(image.body(a)),
                         result=R.compare(b, image.body(a), [r for r, _ in f])))
    records, blob = R.records(image, selected, b"")
    return dict(target_sha256=R.SHA, records=records, details=info), blob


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



def check(doc, blob):
    assert doc["target_sha256"] == R.SHA and len(blob) == 1404
    assert len(doc["records"]) == 2
    frames = U.Frames(D.read_target(D.NODE.read_bytes()))
    key = b"settleOutcome"
    assert image.at(0x2901f4c, 8) == key[:8] and image.at(0x2901f3d, 8) == key[5:]
    assert image.at(image.operand(0x2902a60, 0x2902cb5-0x2902a60), 13) == key
    print(R.SHA, R.measure(image, doc["records"], blob))
    for row, detail, a in zip(doc["records"], doc["details"], CASES, strict=True):
        size, parent, pc = CASES[a]
        assert image.at(pc, 1) == b"\xe8" and image.operand(parent, pc+1-parent) == a
        assert parent < pc < image.ends[parent]-4
        assert "..OutcomeDeployOperation$GT$9serialize" in detail["caller"]
        assert row["start"] == a == detail["start"] and row["end"] == image.ends[a] == a + size
        assert TYPE in row["symbol"] == R.short(detail["symbol"])
        assert R.digest(image.body(a)) == detail["target"]
        for (addr, cie, cfi), expected in zip(detail["unwind"], [parent, a], strict=True):
            assert addr == expected
            assert U.compare(frames.get(addr), frames.read, bytes.fromhex(cie), bytes.fromhex(cfi), None) == 0
        off = row["source_offset"]
        code = blob[off:off+size]
        assert R.digest(code) == row["source_body_sha256"]
        fields = row["relocations"]
        result = R.compare(code, image.body(a), fields)
        assert result == detail["result"]
        literals, labels = [], {}
        for field, (kind, val) in zip(fields, row["refers"], strict=True):
            pos = field["offset"]
            assert field["addend"] == -4 and field["width"] == 4
            if kind == "symbol":
                assert field["kind"] == 4 and code[pos-1] == 0xe8
                labels[pos] = val
            else:
                assert field["kind"] == 2 and kind == "bytes" and R.refers(image, a, pos, (kind, val))
                assert not R.refers(image, a, pos, (kind, val[:-2] + "00"))
                literals.append(bytes.fromhex(val))
        assert [edge[0] for edge in detail["edges"]] == list(labels)
        for pos, dest, name, n, m, matched in detail["edges"]:
            dst = image.operand(a, pos)
            assert name == labels[pos] and hex(dst) == dest and image.ends[dst] == dst + m
            assert not matched or n == m
        names = [b"nameAndDescription", b"sideNames", b"SideMap"]
        if size == 870:
            assert literals == names
            assert [e[1] for e in detail["edges"] if e[-1]] == ["0x231e050"] * 7
            for word, left, right, n in [(b"outcome", 125, 118, 4),
                                         (b"settleFraction", 247, 232, 8),
                                         (b"details", 355, 348, 4)]:
                assert code[left:left+n] == word[:n] and code[right:right+n] == word[-n:]
        else:
            assert literals == [b"outcome", b"settleFraction", b"details"] + names
            assert [e[1] for e in detail["edges"] if e[-1]] == ["0x25e7670", "0x25e7940"]
        assert detail["tuple_control"][0] == size - 16
        assert len(fields) == (17 if size == 870 else 18) and result["relocation_qualified"]
        assert result["equal_non_relocation_bytes"] == size - 4 * len(fields)
        assert not U.same_text(code[:-1], bytes(size), image.body(a))
        for idx in (0, min(labels)-1, size-1):
            bad = bytearray(code)
            bad[idx] ^= 1
            assert not R.compare(bad, image.body(a), fields)["relocation_qualified"]
        for direct, caller in [(0x226c49b, 0x226c320), (0x226c4cb, 0x226c320),
                               (0x22715fb, 0x2271480), (0x227162b, 0x2271480)]:
            assert caller < direct < image.ends[caller]-4
            dst = image.operand(caller, direct+1-caller)
            assert image.at(direct, 1) == b"\xe8"
            assert dst == (0x28ffab0 if direct == 0x22715fb else 0x28ff740)
        print("tuple control", detail["tuple_control"][0], hex(pc), "->", hex(a), "raw", result["raw_equal_bytes"], "fixed",
              result["equal_non_relocation_bytes"], "/", result["non_relocation_bytes"],
              "diff", result["non_relocation_difference_offsets"], "caller raw", detail["caller_raw"],
              "helpers", sum(e[-1] for e in detail["edges"]), "/", len(labels))
    print("CIE and CFI agree, no LSDA. Literal, extent, opcode and boundary controls passed.")


def register(records):
    R.REL = HERE.relative_to(R.ROOT).as_posix()
    assert HERE.parent == PACKETS.resolve()
    assert R.register(image, records) == (2, 1404)
    pins = json.loads(Path("research/byte-windows.json").read_text())["evidence_sha256"]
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
            meta.write_text(json.dumps(doc, indent=2) + "\n")
            data.write_bytes(blob)
        assert json.loads(meta.read_text()) == doc and data.read_bytes() == blob
    else:
        doc = json.loads(meta.read_text())
        check(doc, data.read_bytes())
    if args.register:
        register(doc["records"])
