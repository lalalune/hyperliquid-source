"""RE-005 #3912. Compare the PricedTemplateInstance writers and their immediate callers."""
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
CASES = {0x2907e80: (698, 0x2901c80, 0x2901ee9), 0x2908140: (385, 0x2902a60, 0x2902c87)}
SECOND = {0x2907e80: 0x290242f, 0x2908140: 0x2903236}
TYPE = "..PricedTemplateInstance$GT$9serialize"


def collect(folder):
    fs = objects(folder / "value")
    control = objects(folder / "plain")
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
        # The name is defined in a different ELF object in the derived build.
        (shared,) = [v for r, (k, v) in f if k == "symbol" and r["kind"] == 2]
        assert shared.startswith("anon.")
        definitions = []
        for file in sorted((folder / "value").glob("*.rcgu.o")):
            if file.read_bytes()[:4] == b"\x7fELF":
                symbols = R.read_object(file)[1]
                if shared in symbols:
                    definitions.append(symbols[shared])
        (definition,) = definitions
        assert definition == ("bytes", b"UnvalidatedCollection".hex())
        f = [(r, definition if ref == ("symbol", shared) else ref) for r, ref in f]
        _, plain, original = control[s]
        assert len(plain) == {698: 871, 385: 566}[size]
        assert not any(k == "bytes" and bytes.fromhex(v) == b"UnvalidatedCollection" for _, (k, v) in original)
        selected[a] = (s, b, f), "literals"
        parent_obj, code, fields = fs[p]
        assert [(r["offset"], v) for r, (k, v) in fields if k == "symbol" and TYPE in v] == [
            (site + 1 - parent, s) for site in (pc, SECOND[a])]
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
        (impl,) = [v for _, (k, v) in f if k == "symbol" and "serialize_newtype_struct" in v]
        file, helper, rels = fs[impl]
        dest = 0x226b570 if size == 698 else 0x2270cf0
        (_, raw, _, cie, cfi, lsda), = [x for x in U.object_frames(OBJ.Object(file.read_bytes()), {306})
                                       if x[0] == impl]
        assert raw == helper and lsda is None
        assert U.compare(frames.get(dest), frames.read, cie, cfi, lsda) == 0
        unwind.append([dest, cie.hex(), cfi.hex()])
        _, seq, _ = fs[rels[1][1][1]]
        tail = dict(impl=impl, body=helper.hex(), refs=rels, shared=shared.split(".llvm.")[0],
                    seq_size=len(seq), seq_sha256=R.digest(seq))
        info.append(dict(start=a, tail=tail, plain_control=[len(plain), R.digest(plain)], caller=p, caller_sha256=R.digest(code), caller_raw=result["raw_equal_bytes"],
                         symbol=s, edges=edges, unwind=unwind, target=R.digest(image.body(a)),
                         result=R.compare(b, image.body(a), [r for r, _ in f])))
    records, blob = R.records(image, selected, b"")
    return json.loads(json.dumps(dict(target_sha256=R.SHA, records=records, details=info))), blob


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
    assert doc["target_sha256"] == R.SHA and len(blob) == 1083
    assert len(doc["records"]) == 2
    frames = U.Frames(D.read_target(D.NODE.read_bytes()))
    for parent, off1, off2 in [(0x2901c80, 0x2901ec1, 0x2902408), (0x2902a60, 0x2902c5f, 0x2903213)]:
        assert image.operand(parent, off1-parent) == 0x5ff36c
        assert image.operand(parent, off2-parent) == 0x5ff248
    assert image.at(0x5ff36c, 37) == b"registerStandaloneOutcomeFromTemplate"
    assert image.at(0x5ff248, 24) == b"questionTemplateInstance"
    print(R.SHA, R.measure(image, doc["records"], blob))
    for row, detail, a in zip(doc["records"], doc["details"], CASES, strict=True):
        size, parent, pc = CASES[a]
        assert image.at(pc, 1) == b"\xe8" and image.operand(parent, pc+1-parent) == a
        assert parent < pc < image.ends[parent]-4
        assert "..OutcomeDeployOperation$GT$9serialize" in detail["caller"]
        assert row["start"] == a == detail["start"] and row["end"] == image.ends[a] == a + size
        assert TYPE in row["symbol"] == R.short(detail["symbol"])
        assert R.digest(image.body(a)) == detail["target"]
        for (addr, cie, cfi), expected in zip(detail["unwind"], [parent, a, 0x226b570 if size == 698 else 0x2270cf0], strict=True):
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
        names = [b"UnvalidatedCollection", b"deployerFeeScale"]
        if size == 698:
            assert literals == names and code[114:116] == b"id"
            assert code[232:240] == b"keywordT" and code[217:225] == b"dToValue"
            assert [e[1] for e in detail["edges"] if e[-1]] == ["0x226b570"] + ["0x231e050"] * 7
            helper, seq = 0x226b570, 0x22402e0
        else:
            assert literals == [b"id", b"keywordToValue"] + names
            assert [e[1] for e in detail["edges"] if e[-1]] == ["0x25e7670", "0x25e7940", "0x2270cf0"]
            helper, seq = 0x2270cf0, 0x2223290
        assert detail["plain_control"][0] == {698: 871, 385: 566}[size]
        assert len(fields) == 12 and result["relocation_qualified"]
        assert result["equal_non_relocation_bytes"] == size - 4 * len(fields)
        assert not U.same_text(code[:-1], bytes(size), image.body(a))
        for idx in (0, min(labels)-1, size-1):
            bad = bytearray(code)
            bad[idx] ^= 1
            assert not R.compare(bad, image.body(a), fields)["relocation_qualified"]
        pc2 = SECOND[a]
        assert parent < pc2 < image.ends[parent]-4 and image.at(pc2, 1) == b"\xe8"
        assert image.operand(parent, pc2+1-parent) == a
        (edge,) = [e for e in detail["edges"] if "serialize_newtype_struct" in e[2]]
        assert edge[1] == hex(helper) and edge[3:] == [306, 306, True]
        tail = detail["tail"]
        assert tail["shared"].startswith("anon.") and ".llvm." not in tail["shared"]
        assert edge[2] == R.short(tail["impl"])
        assert "serialize_newtype_struct" in tail["impl"]
        (lit, value), (call, target) = tail["refs"]
        assert lit == dict(kind=2, addend=-4, width=4, offset=160)
        assert call == dict(kind=4, addend=-4, width=4, offset=293)
        assert value == ["bytes", b"expected tuple".hex()] and R.refers(image, helper, 160, value)
        assert target[0] == "symbol" and "collect_seq" in target[1]
        assert image.operand(helper, 293) == seq
        body = bytes.fromhex(tail["body"])
        assert len(body) == 306 and body[292] == 0xe8
        compared = R.compare(body, image.body(helper), [lit, call])
        assert compared["relocation_qualified"] and compared["equal_non_relocation_bytes"] == 298
        assert tail["seq_size"] != len(image.body(seq))
        print("direct helper", hex(helper), "raw", compared["raw_equal_bytes"], "fixed 298/298",
              "collect_seq", hex(seq), tail["seq_size"], "vs", len(image.body(seq)))
        print("plain control", detail["plain_control"][0], hex(pc), "->", hex(a), "raw", result["raw_equal_bytes"], "fixed",
              result["equal_non_relocation_bytes"], "/", result["non_relocation_bytes"],
              "diff", result["non_relocation_difference_offsets"], "caller raw", detail["caller_raw"],
              "helpers", sum(e[-1] for e in detail["edges"]), "/", len(labels))
    print("CIE and CFI agree, no LSDA. Literal, extent, opcode and boundary controls passed.")


def register(records):
    R.REL = HERE.relative_to(R.ROOT).as_posix()
    assert HERE.parent == PACKETS.resolve()
    assert R.register(image, records) == (2, 1083)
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
