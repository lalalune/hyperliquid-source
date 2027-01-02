"""RE-005 #3912. Compare the OutcomeSettlement writers and their immediate callers."""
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
        if not (len(b) == size):
            raise AssertionError()
        _, plain, original = control[s]
        if not (len(plain) == {870: 854, 534: 518}[size]):
            raise AssertionError()
        if not (not any(k == "bytes" and bytes.fromhex(v) == b"SideMap" for _, (k, v) in original)):
            raise AssertionError()
        selected[a] = (s, b, f), "literals"
        parent_obj, code, fields = fs[p]
        result = R.compare(code, image.body(parent), [q for q, _ in fields])
        if not (result["relocation_qualified"]):
            raise AssertionError()
        if not (all(R.refers(image, parent, q["offset"], ref) is not False for q, ref in fields)):
            raise AssertionError()
        unwind = []
        for addr, file, name, body in [(parent, parent_obj, p, code), (a, obj, s, b)]:
            (_, raw, _, cie, cfi, lsda), = [x for x in U.object_frames(OBJ.Object(file.read_bytes()), {len(body)})
                                            if x[0] == name]
            if not (raw == body and lsda is None):
                raise AssertionError()
            if not (U.compare(frames.get(addr), frames.read, cie, cfi, lsda) == 0):
                raise AssertionError()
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
    if not (doc["target_sha256"] == R.SHA and len(blob) == 1404):
        raise AssertionError()
    if not (len(doc["records"]) == 2):
        raise AssertionError()
    frames = U.Frames(D.read_target(D.NODE.read_bytes()))
    key = b"settleOutcome"
    if not (image.at(0x2901f4c, 8) == key[:8] and image.at(0x2901f3d, 8) == key[5:]):
        raise AssertionError()
    if not (image.at(image.operand(0x2902a60, 0x2902cb5-0x2902a60), 13) == key):
        raise AssertionError()
    print(R.SHA, R.measure(image, doc["records"], blob))
    for row, detail, a in zip(doc["records"], doc["details"], CASES, strict=True):
        size, parent, pc = CASES[a]
        if not (image.at(pc, 1) == b"\xe8" and image.operand(parent, pc+1-parent) == a):
            raise AssertionError()
        if not (parent < pc < image.ends[parent]-4):
            raise AssertionError()
        if not ("..OutcomeDeployOperation$GT$9serialize" in detail["caller"]):
            raise AssertionError()
        if not (row["start"] == a == detail["start"] and row["end"] == image.ends[a] == a + size):
            raise AssertionError()
        if not (TYPE in row["symbol"] == R.short(detail["symbol"])):
            raise AssertionError()
        if not (R.digest(image.body(a)) == detail["target"]):
            raise AssertionError()
        for (addr, cie, cfi), expected in zip(detail["unwind"], [parent, a], strict=True):
            if not (addr == expected):
                raise AssertionError()
            if not (U.compare(frames.get(addr), frames.read, bytes.fromhex(cie), bytes.fromhex(cfi), None) == 0):
                raise AssertionError()
        off = row["source_offset"]
        code = blob[off:off+size]
        if not (R.digest(code) == row["source_body_sha256"]):
            raise AssertionError()
        fields = row["relocations"]
        result = R.compare(code, image.body(a), fields)
        if not (result == detail["result"]):
            raise AssertionError()
        literals, labels = [], {}
        for field, (kind, val) in zip(fields, row["refers"], strict=True):
            pos = field["offset"]
            if not (field["addend"] == -4 and field["width"] == 4):
                raise AssertionError()
            if kind == "symbol":
                if not (field["kind"] == 4 and code[pos-1] == 0xe8):
                    raise AssertionError()
                labels[pos] = val
            else:
                if not (field["kind"] == 2 and kind == "bytes" and R.refers(image, a, pos, (kind, val))):
                    raise AssertionError()
                if not (not R.refers(image, a, pos, (kind, val[:-2] + "00"))):
                    raise AssertionError()
                literals.append(bytes.fromhex(val))
        if not ([edge[0] for edge in detail["edges"]] == list(labels)):
            raise AssertionError()
        for pos, dest, name, n, m, matched in detail["edges"]:
            dst = image.operand(a, pos)
            if not (name == labels[pos] and hex(dst) == dest and image.ends[dst] == dst + m):
                raise AssertionError()
            if not (not matched or n == m):
                raise AssertionError()
        names = [b"nameAndDescription", b"sideNames", b"SideMap"]
        if size == 870:
            if not (literals == names):
                raise AssertionError()
            if not ([e[1] for e in detail["edges"] if e[-1]] == ["0x231e050"] * 7):
                raise AssertionError()
            for word, left, right, n in [(b"outcome", 125, 118, 4),
                                         (b"settleFraction", 247, 232, 8),
                                         (b"details", 355, 348, 4)]:
                if not (code[left:left+n] == word[:n] and code[right:right+n] == word[-n:]):
                    raise AssertionError()
        else:
            if not (literals == [b"outcome", b"settleFraction", b"details"] + names):
                raise AssertionError()
            if not ([e[1] for e in detail["edges"] if e[-1]] == ["0x25e7670", "0x25e7940"]):
                raise AssertionError()
        if not (detail["tuple_control"][0] == size - 16):
            raise AssertionError()
        if not (len(fields) == (17 if size == 870 else 18) and result["relocation_qualified"]):
            raise AssertionError()
        if not (result["equal_non_relocation_bytes"] == size - 4 * len(fields)):
            raise AssertionError()
        if not (not U.same_text(code[:-1], bytes(size), image.body(a))):
            raise AssertionError()
        for idx in (0, min(labels)-1, size-1):
            bad = bytearray(code)
            bad[idx] ^= 1
            if not (not R.compare(bad, image.body(a), fields)["relocation_qualified"]):
                raise AssertionError()
        for direct, caller in [(0x226c49b, 0x226c320), (0x226c4cb, 0x226c320),
                               (0x22715fb, 0x2271480), (0x227162b, 0x2271480)]:
            if not (caller < direct < image.ends[caller]-4):
                raise AssertionError()
            dst = image.operand(caller, direct+1-caller)
            if not (image.at(direct, 1) == b"\xe8"):
                raise AssertionError()
            if not (dst == (0x28ffab0 if direct == 0x22715fb else 0x28ff740)):
                raise AssertionError()
        print("tuple control", detail["tuple_control"][0], hex(pc), "->", hex(a), "raw", result["raw_equal_bytes"], "fixed",
              result["equal_non_relocation_bytes"], "/", result["non_relocation_bytes"],
              "diff", result["non_relocation_difference_offsets"], "caller raw", detail["caller_raw"],
              "helpers", sum(e[-1] for e in detail["edges"]), "/", len(labels))
    print("CIE and CFI agree, no LSDA. Literal, extent, opcode and boundary controls passed.")


def register(records):
    R.REL = HERE.relative_to(R.ROOT).as_posix()
    if not (HERE.parent == PACKETS.resolve()):
        raise AssertionError()
    if not (R.register(image, records) == (2, 1404)):
        raise AssertionError()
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
        if not (json.loads(meta.read_text()) == doc and data.read_bytes() == blob):
            raise AssertionError()
    else:
        doc = json.loads(meta.read_text())
        check(doc, data.read_bytes())
    if args.register:
        register(doc["records"])
