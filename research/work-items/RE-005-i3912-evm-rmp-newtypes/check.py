"""RE-005 #3912. Follow exact Rust object symbols from both EvmRawTx arms."""
import argparse
import json
from pathlib import Path
import runpy

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
base = runpy.run_path("research/work-items/RE-005-i3912-multisig-owned-rmp/check.py")
R, U, D, OBJ, objects = (base[k] for k in ("R", "U", "D", "OBJ", "objects"))
image = R.Image(R.NODE.read_bytes())
frames = U.Frames(D.read_target(D.NODE.read_bytes()))
# Caller, Unvalidated literal displacement, child displacement and callee.
ROUTES = {0x44b0c90: (205, 224, 0x41a1c10), 0x44b0e30: (187, 210, 0x41a0cb0)}
NEW = {0x41a1c10: 457, 0x41a0cb0: 617}
HELPERS = {0x41c6610, 0x41c6110, 0x3d4f6d0, 0x3d50270, 0x3d52310, 0x43bd550, 0x43bd910}
GAPS = {0x41c5b90: (413, 410), 0x41c5d30: (980, 977), 0x4592490: (171, 387)}
GOT = {0x64df498: ("handle_error", 0x141e264), 0x64df4a0: ("_rjem_sdallocx", 0x635de30),
       0x64df580: ("_rjem_rallocx", 0x635a790), 0x64df588: ("_rjem_realloc", 0x635a7a0),
       0x64df590: ("_rjem_mallocx", 0x63577f0), 0x64df480: ("_rjem_malloc", 0x6355830)}
EXTERNAL = {0x64df508: "memcpy", 0x63f0a50: "_Unwind_Resume"}


def stable(name):
    return name.partition(".llvm.")[0]


def collect(folder):
    fs, stock = (objects(folder / mode) for mode in ("inline", "stock"))
    queue, controls, accepted = {}, {}, {}
    for a, (_, off, child) in ROUTES.items():
        name, = [s for s, (_, b, _) in fs.items() if "EvmRawTxAction$GT$9serialize" in s
                 and len(b) == len(image.body(a))]
        queue[a] = name
        _, b, fields = fs[name]
        _, neg, links = stock[name]
        assert b == neg and fields == links
        callee, = [v for r, (k, v) in fields if k == "symbol" and r["offset"] == off]
        _, other, refs = stock[callee]
        controls[hex(child)] = dict(name=callee, body=other.hex(),
                                     calls=[stable(v) for r, (k, v) in refs if k == "symbol"])
        accepted[a] = ((name, b, fields), "literals")
        accepted[child] = ((callee, *fs[callee][1:]), a)
    records, blob = R.records(image, accepted, b"")
    rows, seen, gaps = {}, {}, {}
    while queue:
        a, name = queue.popitem()
        if a in seen:
            assert seen[a] == name
            continue
        seen[a] = name
        p, b, fields = fs[name]
        target = image.body(a)
        if a in GAPS:
            gaps[hex(a)] = dict(name=stable(name), body=b.hex(), target=R.digest(target))
            continue
        assert a in accepted or a in HELPERS
        (_, raw, _, cie, cfi, lsda), = [z for z in U.object_frames(OBJ.Object(p.read_bytes()), {len(b)})
                                       if z[0] == name]
        assert raw == b
        links = []
        for r, (k, v) in fields:
            dest = image.operand(a, r["offset"])
            links.append([r, k, stable(v), dest])
            if r["kind"] == 4 and dest != 0x63f0a50:
                assert k == "symbol" and queue.setdefault(dest, v) == v
        native = frames.get(a)
        rows[hex(a)] = dict(name=stable(name), body=None if a in accepted else b.hex(),
                            target=R.digest(target), source=R.digest(b), operands=links,
                            fde=native["fde"], lsda_va=native["lsda"], cie=cie.hex(), cfi=cfi.hex(),
                            lsda=lsda.hex() if lsda else None,
                            result=R.compare(b, target, [r for r, _ in fields]))
    return dict(target_sha256=R.SHA, records=records, rows=rows, gaps=gaps, stock=controls), blob


def check_slots():
    with R.NODE.open("rb") as f:
        elf = ELFFile(f)
        sym = elf.get_section_by_name(".dynsym")
        slots = {r["r_offset"]: (r["r_info_type"], sym.get_symbol(r["r_info_sym"]).name, r["r_addend"])
                 for sec in (".rela.dyn", ".rela.plt") for r in elf.get_section_by_name(sec).iter_relocations()
                 if r["r_offset"] in GOT or r["r_offset"] in (0x64df508, 0x64ee178)}
        assert slots.pop(0x64df508) == (6, "memcpy", 0)
        assert slots.pop(0x64ee178) == (7, "_Unwind_Resume", 0)
        assert slots == {slot: (8, "", target) for slot, (_, target) in GOT.items()}
        assert image.at(0x63f0a50, 2) == b"\xff\x25" and image.operand(0x63f0a50, 2) == 0x64ee178


def check(doc, blob):
    assert doc["target_sha256"] == R.SHA
    print(R.SHA, "including two existing callers", R.measure(image, doc["records"], blob))
    rec = {r["start"]: r for r in doc["records"]}
    rows, gaps = ({int(k, 16): v for k, v in doc[key].items()} for key in ("rows", "gaps"))
    assert rec.keys() == NEW.keys() | ROUTES.keys() and gaps.keys() == GAPS.keys()
    assert rows.keys() == rec.keys() | HELPERS and len(blob) == 1816
    check_slots()
    reached = set()
    for a, row in rows.items():
        target, native = image.body(a), frames.get(a)
        if a in rec:
            r = rec[a]
            b = blob[r["source_offset"]:][:len(target)]
            assert r["symbol"] == R.short(row["name"])
            assert r["relocations"] == [x[0] for x in row["operands"]]
            assert r["refers"] == [[k, R.short(v)] for _, k, v, _ in row["operands"]]
        else:
            b = bytes.fromhex(row["body"])
        assert row["source"] == R.digest(b) and row["target"] == R.digest(target)
        assert len(b) == native["size"] == len(target)
        assert row["fde"] == native["fde"] and row["lsda_va"] == native["lsda"]
        args = [bytes.fromhex(row[k]) if row[k] else None for k in ("cie", "cfi", "lsda")]
        delta = U.compare(native, frames.read, *args)
        assert delta == 0
        assert len(args[2] or b"") == (20 if a in NEW else 0)
        fields = [x[0] for x in row["operands"]]
        result = R.compare(b, target, fields)
        assert result == row["result"] and result["relocation_qualified"]
        print(hex(a), hex(native["fde"]), len(b), "raw", result["raw_equal_bytes"],
              "fixed", result["equal_non_relocation_bytes"], "CFI nops", delta, "LSDA", len(args[2] or b""))
        for r, k, v, dest in row["operands"]:
            off = r["offset"]
            assert r["width"] == 4 and r["addend"] == -4 and image.operand(a, off) == dest
            if k == "bytes":
                assert r["kind"] == 2 and R.refers(image, a, off, (k, v))
                assert not R.refers(image, a, off, (k, bytes.fromhex(v).swapcase().hex()))
                continue
            assert k == "symbol"
            reached.add(dest)
            if r["kind"] == 9:
                assert b[off-2:off] == b"\xff\x15"
                assert v == "memcpy" if dest == 0x64df508 else v.endswith(GOT[dest][0])
            else:
                assert r["kind"] == 4 and b[off-1] == 0xe8
                assert v == ("_Unwind_Resume" if dest == 0x63f0a50 else (rows | gaps)[dest]["name"])
        if a in NEW:
            masked = {j for r in fields for j in range(r["offset"], r["offset"]+4)}
            assert len(b) == NEW[a] and len(masked) == 4*len(fields)
            for i in range(len(b)):
                if i in masked:
                    continue
                bad = bytearray(b)
                bad[i] ^= 1
                assert not R.compare(bad, target, fields)["relocation_qualified"]
            assert not U.same_text(b[:-1], bytes(len(b)), target)
            assert b"\x48\x83\xf9\x0a" in b[:26] and b"_ExtStru" in b[:36]
            assert b[59:].startswith(bytes.fromhex("41807e1a007452" if a == 0x41a1c10 else "41807c240a007452"))
            assert any(dest == 0x7c65df and bytes.fromhex(v) == b"expected tuple"
                       for _, k, v, dest in row["operands"] if k == "bytes")
    assert reached == NEW.keys() | HELPERS | GAPS.keys() | GOT.keys() | EXTERNAL.keys()
    for a, (literal, off, child) in ROUTES.items():
        assert rec[a]["basis"] == "literals" and rec[child]["basis"] == a
        assert "EvmRawTxAction" in rows[a]["name"] and "serialize_newtype_struct" in rows[child]["name"]
        assert image.operand(a, literal) == 0x7db279 and image.at(0x7db279, 11) == b"Unvalidated"
        assert image.operand(a, off) == child and image.at(a+off-1, 1) == b"\xe8"
        assert [(v, dest) for r, k, v, dest in rows[a]["operands"] if r["offset"] == off] == [
            (rows[child]["name"], child)]
        control = doc["stock"][hex(child)]
        assert control["name"] == rows[child]["name"] and len(bytes.fromhex(control["body"])) == 348
        assert any("9write_bin" in s for s in control["calls"])
        # A call to the other writer passes the byte mask but fails the binding.
        twin, = NEW.keys() - {child}
        wrong = bytearray(image.body(a))
        wrong[off:off+4] = (twin-a-off-4).to_bytes(4, "little", signed=True)
        assert R.compare(wrong, image.body(a), rec[a]["relocations"])["relocation_qualified"]
        assert a+off+4+int.from_bytes(wrong[off:off+4], "little", signed=True) == twin != child
        print(hex(a+off-1), "Unvalidated ->", hex(child), "stock 348 and swapped route rejected")
    for a, edges in ((0x41c5b90, (16, 79, 75, 170, 203)), (0x41c5d30, (19, 206, 199, 424, 848))):
        # Read the two cutoffs and three returned markers from the actual length helpers.
        b = image.body(a)
        first, second, *returns = edges
        assert b[first:first+2] == b"\x81\xfa" and b[second:second+2] == b"\x81\xfd"
        cutoffs = [int.from_bytes(b[i+2:i+6], "little") for i in (first, second)]
        assert cutoffs == [256, 65536]
        assert [b[i:i+2].hex() for i in returns] == ["b0c4", "b0c5", "b0c6"]
        print(hex(a), "cutoffs", cutoffs, "returned markers c4 c5 c6")
    for a, gap in gaps.items():
        assert gap["target"] == R.digest(image.body(a))
        assert (len(bytes.fromhex(gap["body"])), len(image.body(a))) == GAPS[a]
        print(hex(a), gap["name"], "gap", *GAPS[a])
    print("GOT, PLT, call symbols, literal, extent and single-byte corruption checks passed")


def register(records):
    assert HERE.parent == Path("research/work-items").resolve()
    R.REL = HERE.relative_to(R.ROOT).as_posix()
    # First-party roots in this small driver. Both parents already have windows.
    R.CRATE = "evm_rmp..payload.."
    assert R.action_called(image, records) == NEW.keys()
    assert R.register(image, records) == (2, 1074)
    pins = json.loads(Path("research/byte-windows.json").read_text(encoding="utf-8"))["evidence_sha256"]
    for filename in ("comparison.json", "bodies.bin"):
        pins[R.REL + "/" + filename] = R.digest((HERE / filename).read_bytes())
    base["replace_windows"](R.ROOT, {}, pins)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--objects", type=Path)
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--register", action="store_true")
    args = ap.parse_args()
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
