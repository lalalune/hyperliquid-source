"""RE-005 #3912. Check two Action decoders reached through MultiSigPayload."""
import argparse
from collections import Counter
import importlib.util
import json
from pathlib import Path
import runpy

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
PACKETS = Path("research/work-items")
spec = importlib.util.spec_from_file_location("decoder", PACKETS / "RE-010-alt-action-deserializers/rebuild.py")
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)
base = runpy.run_path(str(PACKETS / "RE-005-i3912-multisig-owned-rmp/check.py"))
U, D, OBJ = (base[k] for k in ("U", "D", "OBJ"))
image = R.Image(R.NODE.read_bytes())
frames = U.Frames(D.read_target(D.NODE.read_bytes()))
# Size, MultiSigPayload caller, call opcode, table, SpotDeploy and UserOutcome readers.
CASES = {0x36baef0: (8959, 0x39b8f20, 0x39b95ad, 0x79a51c, 0x3b5c2e0, 0x3b5e6b0),
         0x36b8c90: (8796, 0x3a1f060, 0x3a1f680, 0x79a3ac, 0x3b5bf90, 0x3b5e360)}
ENUMS = {27: ("SpotDeployAction", 0x643f048, 16), 79: ("UserOutcomeAction", 0x643fa38, 4)}


def collect(folder, deps):
    funcs = R.read_objects(folder)
    controls = R.read_objects(deps / R.TRIPLE / "release/deps")
    objects = {}
    for path in sorted(folder.glob("*.rcgu.o")):
        if path.read_bytes()[:4] != b"\x7fELF":
            continue
        for s, b, f in R.read_object(path)[0]:
            if "..Action$GT$11deserialize" in s:
                objects[s] = path
    byname = {}
    counts = Counter(s for s, _, _ in funcs)
    for s, b, f in funcs:
        if counts[s] == 1:
            byname[s] = b, f
    accepted, details = {}, {}
    for a, (size, *_) in CASES.items():
        s, = [s for s in objects if len(byname[s][0]) == size]
        b, f = byname[s]
        accepted[a] = ((s, b, f), "literals")
        (_, raw, _, cie, cfi, lsda), = [z for z in U.object_frames(OBJ.Object(objects[s].read_bytes()), {size})
                                       if z[0] == s]
        assert b == raw and lsda is None
        _, negative, refs = next(row for row in controls if "..Action$GT$11deserialize" in row[0]
                                 and len(row[1]) == size + 50)
        negative_names = [[r["offset"], v] for r, (k, v) in refs if k == "bytes"
                          and v in {name.encode().hex() for name, _, _ in ENUMS.values()}]
        calls = []
        for r, (kind, symbol) in f:
            if r["kind"] != 4:
                continue
            assert kind == "symbol"
            pc = r["offset"]
            dst = image.operand(a, pc)
            t = image.body(dst)
            x, fields = byname[symbol]
            row = dict(offset=pc, dest=dst, name=symbol.partition(".llvm.")[0],
                       source=R.digest(x), target=R.digest(t), size=len(x), extent=len(t))
            if len(t) == len(x):
                result = R.compare(x, t, [q for q, _ in fields])
                row["fixed_differences"] = len(result["non_relocation_difference_offsets"])
                if result["relocation_qualified"]:
                    checked = [R.refers(image, dst, q["offset"], ref) for q, ref in fields]
                    row["bad_data"] = checked.count(False)
                    row["checked_data"] = checked.count(True)
            if any(name in symbol for name, _, _ in ENUMS.values()):
                row["wrapper"] = x.hex()
                # Compare the enum body behind the short trampoline independently.
                enum_name = fields[-1][1][1]
                inner, operands = byname[enum_name]
                row["reader"] = dict(size=len(inner), source=R.digest(inner))
                if len(inner) == len(t):
                    visitor, = [(q["offset"], w) for q, (k, w) in operands if k == "symbol" and "visit_enum" in w]
                    off, visit_name = visitor
                    visit = image.operand(dst, off)
                    row["reader"].update(body=inner.hex(), refs=[[q, k, R.short(w) if k == "symbol" else w]
                                                                for q, (k, w) in operands],
                                         visitor=[off, visit, len(byname[visit_name][0]), len(image.body(visit))])
                row["enum"] = [[q["offset"], k, R.short(v) if k == "symbol" else v]
                               for q, (k, v) in fields]
            calls.append(row)
        details[hex(a)] = dict(name=s, fde=frames.get(a)["fde"], cie=cie.hex(), cfi=cfi.hex(),
                               target=R.digest(image.body(a)), calls=calls, negative_names=negative_names,
                               negative_size=len(negative), negative=R.digest(negative),
                               result=R.compare(b, image.body(a), [r for r, _ in f]))
    records, blob = R.records(image, accepted, b"")
    return dict(R.pack(records), details=details), blob


def check(doc, blob):
    assert doc["target_sha256"] == R.SHA and len(blob) == 17755
    records = R.unpack(doc)
    print(R.SHA, R.measure(image, records, blob))
    assert {r["start"] for r in records} == CASES.keys() and len(records) == 2
    assert not R.reused(records)
    with R.NODE.open("rb") as f:
        elf = ELFFile(f)
        slot, = [r for r in elf.get_section_by_name(".rela.dyn").iter_relocations() if r["r_offset"] == 0x64df508]
        assert slot["r_info_type"] == 6 and elf.get_section_by_name(".dynsym").get_symbol(slot["r_info_sym"]).name == "memcpy"
    for r in records:
        a = r["start"]
        size, caller, pc, table, spot, user = CASES[a]
        t = image.body(a)
        b = blob[r["source_offset"]:][:size]
        row = doc["details"][hex(a)]
        assert r["symbol"] == R.short(row["name"]) and "..Action$GT$11deserialize" in r["symbol"]
        assert row["target"] == R.digest(t) and r["basis"] == "literals"
        assert caller < pc < image.ends[caller]-4 and image.at(pc, 1) == b"\xe8" and image.operand(pc, 1) == a
        fr = frames.get(a)
        assert fr["size"] == size and row["fde"] == fr["fde"]
        assert U.compare(fr, frames.read, bytes.fromhex(row["cie"]), bytes.fromhex(row["cfi"]), None) == 0
        fields = r["relocations"]
        assert Counter(q["kind"] for q in fields) == {2: 179, 4: 93, 9: 8}
        result = R.compare(b, t, fields)
        assert result == row["result"] and result["relocation_qualified"]
        print(hex(a), hex(fr["fde"]), size, "raw", result["raw_equal_bytes"],
              "fixed", result["equal_non_relocation_bytes"], "CFI equal, no LSDA")
        calls = {c["offset"]: c for c in row["calls"]}
        assert len(calls) == 93
        totals = Counter()
        branch = None
        for q, (k, v) in zip(fields, r["refers"], strict=True):
            off = q["offset"]
            dst = image.operand(a, off)
            assert q["width"] == 4 and q["addend"] == -4
            if q["kind"] == 2:
                assert R.refers(image, a, off, (k, v))
                if k == "table":
                    assert branch is None and dst == table and len(v) == 92 and all(0 <= j < size for j in v)
                    branch = v
                    wrong = v.copy()
                    wrong[27], wrong[79] = v[79], v[27]
                    assert not R.refers(image, a, off, (k, wrong))
                elif k == "bytes" and v == b"type".hex():
                    assert not R.refers(image, a, off, (k, b"Type".hex()))
            elif q["kind"] == 9:
                assert k == "symbol" and v == "memcpy" and dst == 0x64df508 and b[off-2:off] == b"\xff\x15"
            else:
                c = calls[off]
                assert k == "symbol" and v == R.short(c["name"]) and c["dest"] == dst and b[off-1] == 0xe8
                assert c["extent"] == len(image.body(dst)) and c["target"] == R.digest(image.body(dst))
                if c["size"] != c["extent"]:
                    totals["size gap"] += 1
                elif c["fixed_differences"] or c["bad_data"]:
                    totals["code or data gap"] += 1
                else:
                    totals["qualified"] += 1
        print("E8 sites", dict(totals), "memcpy 8, data 179, table", hex(table))
        assert row["negative_size"] == size + 50
        assert {v for _, v in row["negative_names"]} == {name.encode().hex() for name, _, _ in ENUMS.values()}
        for index, dest in ((27, spot), (79, user)):
            name, variants, count = ENUMS[index]
            c = calls[branch[index]+9]
            assert c["dest"] == dest and name in c["name"] and c["size"] == 66
            assert R.digest(bytes.fromhex(c["wrapper"])) == c["source"]
            (_, k, ident), (_, kind, names), (_, sym, decoder) = c["enum"]
            assert (k, ident, kind, len(names)) == ("bytes", name.encode().hex(), "strings", count)
            assert sym == "symbol" and "deserialize_enum" in decoder
            for i, text in enumerate(names):
                slot = variants + 16*i
                assert int.from_bytes(image.at(slot+8, 8), "little") == len(text)//2
                assert image.at(image.pointers[slot], len(text)//2).hex() == text
            inner = c["reader"]
            if a == 0x36b8c90:
                x = bytes.fromhex(inner["body"])
                assert len(x) == inner["size"] == c["extent"] == 835 and R.digest(x) == inner["source"]
                refs = inner["refs"]
                assert R.compare(x, image.body(dest), [q for q, _, _ in refs])["relocation_qualified"]
                assert all(R.refers(image, dest, q["offset"], (k, w)) is not False for q, k, w in refs)
                off, target, built, extent = inner["visitor"]
                assert any(q["offset"] == off and k == "symbol" and "visit_enum" in w for q, k, w in refs)
                assert image.operand(dest, off) == target and len(image.body(target)) == extent != built
                print("Inner enum 835 qualified, visitor", hex(target), built, "vs", extent)
            else:
                assert c["extent"] == 1087 and inner["size"] == 1114
            print(index, name, "call", hex(a+c["offset"]-1), "to", hex(dest), "66 vs", c["extent"])
        for i in (0, branch[27], branch[79]+8, size-1):
            bad = bytearray(b)
            bad[i] ^= 1
            assert not R.compare(bad, t, fields)["relocation_qualified"]
        assert not U.same_text(b[:-1], bytes(size), t)
        print("stock size", row["negative_size"], "extent, table, literal and code controls passed")


def register(doc):
    assert HERE.parent == PACKETS.resolve()
    R.REL = HERE.relative_to(R.ROOT).as_posix()
    R.PREFIX = "node115-aw-outlined-action-decoder-"
    assert R.register(image, R.unpack(doc)) == (2, 17755)
    pins = json.loads((R.ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))["evidence_sha256"]
    for name in ("bodies.bin", "comparison.json"):
        pins[R.REL + "/" + name] = R.digest((HERE / name).read_bytes())
    base["replace_windows"](R.ROOT, {}, pins)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", type=Path, nargs=2, metavar=("OBJECTS", "DEPS"))
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--register", action="store_true")
    args = ap.parse_args()
    meta, data = HERE / "comparison.json", HERE / "bodies.bin"
    if args.build:
        doc, blob = collect(*args.build)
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
