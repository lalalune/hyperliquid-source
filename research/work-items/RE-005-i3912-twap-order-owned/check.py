"""RE-005 #3912. Owned-buffer TwapOrderAction. Static object and FDE replay."""
import argparse
import json
from pathlib import Path
import runpy

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
base = runpy.run_path("research/work-items/RE-005-i3912-multisig-owned-rmp/check.py")
R, U, D, OBJ, objects = (base[k] for k in ("R", "U", "D", "OBJ", "objects"))
A, PARENT, TABLE = 0x28bd1a0, 0x2bcbbf0, 0x6095dc
MATCH = {0x25e9f10, 0x25eab50, 0x25e8bf0, 0x226a340, 0x29410e0, 0x231e050, 0x292bc40}
GAPS = {0x26100c0: (238, 213), 0x41c57f0: (565, 915)}
NESTED = {0x231dc90, 0x292c3c0}
GOT = {0x64df498: ("handle_error", 0x141e264), 0x64df4a0: ("_rjem_sdallocx", 0x635de30),
       0x64df580: ("_rjem_rallocx", 0x635a790), 0x64df588: ("_rjem_realloc", 0x635a7a0),
       0x64df590: ("_rjem_mallocx", 0x63577f0), 0x64df480: ("_rjem_malloc", 0x6355830)}
image = R.Image(R.NODE.read_bytes())


def stable(name):
    # Drop only the per-build ThinLTO discriminator after object resolution.
    return name.partition(".llvm.")[0]


def collect(folder):
    fs = objects(folder / "hint")
    name, = [s for s, (_, b, _) in fs.items() if "TwapOrderAction$GT$9serialize" in s and len(b) == 1499]
    _, body, refs = fs[name]
    records, blob = R.records(image, {A: ((name, body, refs), "literals")}, b"")
    _, control, links = objects(folder / "always")[name]
    assert [r for r, _ in links] == records[0]["relocations"]
    (caller, off), = [(s, r["offset"]) for s, (_, _, f) in fs.items() if "..Action$GT$9serialize" in s
                      for r, ref in f if ref == ("symbol", name)]
    _, parent, links = fs[caller]
    arm = dict(symbol=caller, field=off, size=len(parent), sha256=R.digest(parent),
               source=parent[off-102:off+4].hex(), target=image.at(PARENT+2223, 106).hex(),
               operands=[[r, *v] for r, v in links if off-102 < r["offset"] <= off])
    rows, gaps = {}, {}
    pending = {A: name}
    for r, (k, v) in refs:
        if k != "symbol" or v not in fs:
            continue
        dest = image.operand(A, r["offset"])
        if dest in MATCH:
            assert pending.setdefault(dest, v) == v
        else:
            b = fs[v][1]
            gaps[hex(dest)] = dict(name=stable(v), size=len(b), sha256=R.digest(b), target=R.digest(image.body(dest)))
    for addr, symbol in list(pending.items()):
        for r, (k, v) in fs[symbol][2]:
            dest = image.operand(addr, r["offset"])
            if dest in NESTED:
                assert k == "symbol" and pending.setdefault(dest, v) == v
    for addr, symbol in pending.items():
        path, b, links = fs[symbol]
        (_, raw, _, cie, cfi, lsda), = [
            x for x in U.object_frames(OBJ.Object(path.read_bytes()), {len(b)}) if x[0] == symbol]
        assert b == raw
        target = image.body(addr)
        rows[hex(addr)] = dict(name=stable(symbol), body=b.hex() if addr != A else None,
            source=R.digest(b), target=R.digest(target), cie=cie.hex(), cfi=cfi.hex(),
            lsda=lsda.hex() if lsda else None, result=R.compare(b, target, [r for r, _ in links]),
            operands=[[r, k, stable(v), image.operand(addr, r["offset"])] for r, (k, v) in links])
    return dict(target_sha256=R.SHA, records=records, arm=arm, rows=rows, gaps=gaps,
                control=control.hex(), negative=R.compare(control, image.body(A), records[0]["relocations"])), blob


def check_arm(arm, child):
    assert image.operand(PARENT, 29) == TABLE
    pc = TABLE + int.from_bytes(image.at(TABLE+36*4, 4), "little", signed=True)
    assert pc == 0x2bcc49f and pc+102 == PARENT+2325 and image.operand(pc, 102) == A
    assert arm["field"] == 2325 and arm["size"] == 10614 and len(image.body(PARENT)) == 10613
    target, src = image.at(pc, 106), bytes.fromhex(arm["source"])
    assert target.hex() == arm["target"] and target[:4].hex() == "4883c608" and target[101] == 0xe8
    keys = ["Action", "TwapOrder", "type", "twapOrder"]
    mask = bytearray(106)
    for (r, k, v), off in zip(arm["operands"], [7, 28, 49, 70, 102], strict=True):
        assert r == dict(offset=2223+off, kind=4 if off == 102 else 2, width=4, addend=-4)
        mask[off:off+4] = b"\xff"*4
        if off == 102:
            assert k == "symbol" and v == child
        else:
            key = keys.pop(0)
            assert k == "bytes" and v == key.encode().hex() and R.refers(image, pc, off, (k, v))
            assert int.from_bytes(target[off+14:off+18], "little") == len(key)
            assert not R.refers(image, pc, off, (k, key.swapcase().encode().hex()))
    assert U.same_text(src, mask, target) and not U.same_text(src, mask, image.at(pc+1, 106))
    print("Arm 36", hex(pc), "call", hex(pc+101), "106 bytes, 5 displacement fields")


def check(doc, blob):
    assert doc["target_sha256"] == R.SHA
    print(R.SHA)
    rec, = doc["records"]
    assert rec["start"] == A and rec["end"] == A+len(blob) == A+1499 and rec["source_offset"] == 0
    assert rec["basis"] == "literals" and "TwapOrderAction$GT$9serialize" in rec["symbol"]
    R.measure(image, [rec], blob)
    rows = {int(k, 16): v for k, v in doc["rows"].items()}
    gaps = {int(k, 16): v for k, v in doc["gaps"].items()}
    assert rows.keys() == MATCH | NESTED | {A} and gaps.keys() == GAPS.keys()
    check_arm(doc["arm"], rows[A]["name"])
    frames = U.Frames(D.read_target(D.NODE.read_bytes()))
    reached, indirect = set(), set()
    for addr, row in rows.items():
        b = blob if addr == A else bytes.fromhex(row["body"])
        target = image.body(addr)
        assert image.ends[addr] == addr+len(b)
        assert row["source"] == R.digest(b) and row["target"] == R.digest(target)
        args = [bytes.fromhex(row[k]) if row[k] else None for k in ("cie", "cfi", "lsda")]
        delta = U.compare(frames.get(addr), frames.read, *args)
        assert delta == 0
        fields = [r for r, *_ in row["operands"]]
        if addr == A:
            assert len(args[2]) == 36 and fields == rec["relocations"] and len(fields) == 31
            assert rec["symbol"] == R.short(row["name"])
            assert rec["refers"] == [[k, R.short(v) if k == "symbol" else v] for _, k, v, _ in row["operands"]]
        for r, k, v, dest in row["operands"]:
            off = r["offset"]
            assert r["width"] == 4 and r["addend"] == -4 and image.operand(addr, off) == dest
            if k == "bytes":
                assert r["kind"] == 2 and R.refers(image, addr, off, (k, v))
                assert not R.refers(image, addr, off, (k, bytes.fromhex(v).swapcase().hex()))
            elif r["kind"] == 9:
                assert k == "symbol" and b[off-2:off] in (b"\xff\x15", b"\xff\x25")
                if dest == 0x64df508:
                    assert v == "memcpy"
                else:
                    assert v.endswith(GOT[dest][0])
                    indirect.add(dest)
            else:
                assert k == "symbol" and r["kind"] == 4 and b[off-1] == 0xe8
                if dest == 0x63f0a50:
                    assert v == "_Unwind_Resume"
                else:
                    assert (rows if dest in rows else gaps)[dest]["name"] == v
                    reached.add(dest)
        result = R.compare(b, target, fields)
        assert result == row["result"] and result["relocation_qualified"]
        print(hex(addr), len(b), "raw", result["raw_equal_bytes"], "fixed", result["equal_non_relocation_bytes"],
              "CFI delta", delta, "LSDA", len(args[2] or b""))
    assert reached == MATCH | NESTED | GAPS.keys() and indirect == GOT.keys()
    for dest, gap in gaps.items():
        assert (gap["size"], len(image.body(dest))) == GAPS[dest]
        assert gap["target"] == R.digest(image.body(dest))
        print("helper gap", hex(dest), *GAPS[dest])
    with R.NODE.open("rb") as f:
        elf = ELFFile(f)
        memcpy, = [r for r in elf.get_section_by_name(".rela.dyn").iter_relocations() if r["r_offset"] == 0x64df508]
        assert elf.get_section_by_name(".dynsym").get_symbol(memcpy["r_info_sym"]).name == "memcpy"
        slots = {r["r_offset"]: (r["r_info_type"], r["r_addend"])
                 for r in elf.get_section_by_name(".rela.dyn").iter_relocations() if r["r_offset"] in GOT}
        assert slots == {slot: (8, address) for slot, (_, address) in GOT.items()}
        assert image.at(0x63f0a50, 2) == b"\xff\x25" and image.operand(0x63f0a50, 2) == 0x64ee178
        resume, = [r for r in elf.get_section_by_name(".rela.plt").iter_relocations() if r["r_offset"] == 0x64ee178]
        assert elf.get_section_by_name(".dynsym").get_symbol(resume["r_info_sym"]).name == "_Unwind_Resume"
    fields = rec["relocations"]
    control = bytes.fromhex(doc["control"])
    assert len(control) == len(blob)
    neg = R.compare(control, image.body(A), fields)
    assert neg == doc["negative"] and not neg["relocation_qualified"]
    assert neg["non_relocation_difference_offsets"] == [332, 333, 528, 529, 595, 596, 677, 678]
    for i in (332, 528, 595, 677):
        assert control[i-4:i+2].hex() == "41807f1b0074" and blob[i-4:i+2].hex() == "41807f1b0175"
        print(hex(A+i-4), control[i-4:i+3].hex(), image.at(A+i-4, 7).hex())
    for i in (0, 74, 332, 764, 849, 1494):
        bad = bytearray(blob)
        bad[i] ^= 1
        assert not R.compare(bad, image.body(A), fields)["relocation_qualified"]
    assert not U.same_text(blob[:-1], bytes(len(blob)), image.body(A))
    print("Control raw", neg["raw_equal_bytes"], "fixed", neg["equal_non_relocation_bytes"], "corruptions rejected")


def register(records):
    R.REL = HERE.relative_to(R.ROOT).as_posix()
    assert HERE.parent == Path("research/work-items").resolve()
    assert R.register(image, records) == (1, 1499)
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
