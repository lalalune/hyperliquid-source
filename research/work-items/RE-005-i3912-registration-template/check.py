"""RE-005 #3912. Compare the Template writers and their immediate callers."""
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
CASES = {0x2901520: (1738, 0x2901c80, 0x2902057), 0x2900d90: (1023, 0x2902a60, 0x2902d89)}
TYPE = "..Template$GT$9serialize"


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
        assert len(plain) == size - 12
        assert not any(k == "bytes" and bytes.fromhex(v) == b"SideMap" for _, (k, v) in original)
        selected[a] = (s, b, f), "literals"
        parent_obj, code, fields = fs[p]
        result = R.compare(code, image.body(parent), [q for q, _ in fields])
        assert result["relocation_qualified"]
        assert all(R.refers(image, parent, q["offset"], ref) is not False for q, ref in fields)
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
    return dict(target_sha256=R.SHA, records=records[1:], negative=records[0], details=info), blob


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
    assert doc["target_sha256"] == R.SHA and len(blob) == 2761
    assert len(doc["records"]) == 1
    frames = U.Frames(D.read_target(D.NODE.read_bytes()))
    for start, operand in [(0x2901c80, 0x290203e), (0x2902a60, 0x2902d61)]:
        assert image.operand(start, operand - start) == 0x450f90
        assert image.at(0x450f90, 16) == b"registerTemplate"
    for start, pc, dst in [(0x2907bc0, 0x2907c54, 0x2901520), (0x2907a80, 0x2907b21, 0x2900d90)]:
        assert start < pc < image.ends[start]-4
        assert image.at(pc, 1) == b"\xe8" and image.operand(start, pc+1-start) == dst
    print(R.SHA, R.measure(image, doc["records"], blob))
    for row, detail, a in zip(doc["records"] + [doc["negative"]], doc["details"], CASES, strict=True):
        size, parent, pc = CASES[a]
        assert image.at(pc, 1) == b"\xe8" and image.operand(parent, pc+1-parent) == a
        assert parent < pc < image.ends[parent]-4
        assert "..OutcomeDeployOperation$GT$9serialize" in detail["caller"]
        assert row["start"] == a == detail["start"] and row["end"] == image.ends[a] == a + size
        assert TYPE in row["symbol"] == R.short(detail["symbol"])
        assert detail["tuple_control"][0] == size - 12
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
        tail = [b"sideNames", b"SideMap", b"parent"]
        common = [b"keywordToHint", b"UnvalidatedCollection"]
        if size == 1738:
            assert literals == [b"nameAndDescription", b"standaloneOutcome"] + common + tail
            assert [e[1] for e in detail["edges"] if e[-1]] == [
                "0x25e7540", "0x25e7540", "0x22724c0", "0x25e7c10", "0x25e7c10"] + ["0x231e050"] * 16
            assert len(fields) == 36 and result["relocation_qualified"]
            assert result["equal_non_relocation_bytes"] == 1594
            assert not U.same_text(code[:-1], bytes(size), image.body(a))
            for idx in (0, 149, 888, size-1):
                bad = bytearray(code)
                bad[idx] ^= 1
                assert not R.compare(bad, image.body(a), fields)["relocation_qualified"]
        else:
            assert literals == [b"id", b"role", b"question", b"nameAndDescription"] + common + [
                b"standaloneOutcome", b"questionOutcome"] + tail
            assert result["non_relocation_difference_offsets"] == [289, 290]
            assert code[285:292].hex() == "41807f0b00741e"
            assert image.at(a+285, 7).hex() == "41807f0b01751e"
            assert not result["relocation_qualified"]
        print("tuple control", detail["tuple_control"][0], hex(pc), "->", hex(a), "raw", result["raw_equal_bytes"], "fixed",
              result["equal_non_relocation_bytes"], "/", result["non_relocation_bytes"],
              "diff", result["non_relocation_difference_offsets"], "caller raw", detail["caller_raw"],
              "helpers", sum(e[-1] for e in detail["edges"]), "/", len(labels))
    print("CIE and CFI agree, no LSDA. Literal, extent, opcode and boundary controls passed.")


def register(records):
    R.REL = HERE.relative_to(R.ROOT).as_posix()
    assert HERE.parent == PACKETS.resolve()
    assert R.register(image, records) == (1, 1738)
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
