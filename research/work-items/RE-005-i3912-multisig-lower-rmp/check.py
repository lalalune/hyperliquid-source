"""RE-005 #3912. The lower owned MultiSig arm, including its own rmp call targets."""
import argparse
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
PREV = Path("research/work-items/RE-005-i3912-multisig-owned-rmp")
spec = importlib.util.spec_from_file_location("owned_multisig", PREV / "check.py")
ms = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ms)
R, U, D = ms.R, ms.U, ms.D
image = ms.image = R.Image(R.NODE.read_bytes())
START, PARENT, TABLE = 0x2d452c0, 0x2bcbbf0, 0x6095dc
UPPER = 0x3c26dd0
# Use the same ELF extractor and registrar, parameterized for this call site.
ms.CASES = {START: (1205, PARENT, TABLE, 52, 9565)}
ms.TWIN = UPPER
ms.HERE = HERE
HELPERS = {0x25e8bf0, 0x2631340, 0x226e9f0, 0x24a5850, 0x2425640, 0x231e050}


NESTED = {0x231dc90, 0x25e7c10, 0x25eab50, 0x2dd30f0, 0x25e9f10, 0x227e1b0}


def collect(folder):
    doc, blob = ms.collect(folder)
    fs = ms.objects(folder / "distinct")
    # Retain exact compiler names through traversal. Two different monomorphs
    # point at one Signature body, each with its own serialize_uint reference.
    todo = [(START, doc["routes"][0]["child"])]
    seen = set()
    while todo:
        addr, symbol = todo.pop()
        if (addr, symbol) in seen:
            continue
        seen.add((addr, symbol))
        path, b, refs = fs[symbol]
        if addr in NESTED:
            (_, raw, _, cie, cfi, lsda), = [
                z for z in U.object_frames(ms.OBJ.Object(path.read_bytes()), {len(b)}) if z[0] == symbol]
            assert raw == b
            operands = [[r, k, R.short(v), image.operand(addr, r["offset"])] for r, (k, v) in refs]
            row = dict(start=addr, name=R.short(symbol), body=b.hex(), source=R.digest(b),
                       target=R.digest(image.body(addr)), operands=operands, cie=cie.hex(),
                       cfi=cfi.hex(), lsda=lsda.hex() if lsda else None,
                       result=R.compare(b, image.body(addr), [r for r, _ in refs]))
            if row not in doc["details"]:
                doc["details"].append(row)
        if addr == 0x2631340:
            assert R.digest(b) == next(x["source"] for x in doc["details"] if x["start"] == addr)
        for r, (k, v) in refs:
            dest = image.operand(addr, r["offset"])
            if r["kind"] == 4 and dest not in (PARENT, 0x63f0a50):
                assert k == "symbol" and dest in HELPERS | NESTED
                todo.append((dest, v))
            if dest == 0x64e4d08:
                assert "to_hex_raw" in v
                doc["hex_gap"] = dict(symbol=R.short(v), length=len(fs[v][1]), sha256=R.digest(fs[v][1]))
    doc["aliases"] = [[addr, name] for addr, name in sorted(seen)]
    return doc, blob


def check_links(doc, rows):
    from elftools.elf.elffile import ELFFile
    with R.NODE.open("rb") as f:
        elf = ELFFile(f)
        syms = elf.get_section_by_name(".dynsym")
        relocs = {}
        for section in (".rela.dyn", ".rela.plt"):
            for r in elf.get_section_by_name(section).iter_relocations():
                if r["r_offset"] in (0x64df508, 0x64ee178, 0x64e4d08):
                    relocs[r["r_offset"]] = (r["r_info_type"], syms.get_symbol(r["r_info_sym"]).name, r["r_addend"])
    assert relocs == {0x64df508: (6, "memcpy", 0), 0x64ee178: (7, "_Unwind_Resume", 0),
                      0x64e4d08: (8, "", 0x2eabb50)}
    assert image.at(0x63f0a50, 2) == b"\xff\x25" and image.operand(0x63f0a50, 2) == 0x64ee178
    assert doc["hex_gap"]["length"] == 558 and len(image.body(0x2eabb50)) == 398
    for addr, name in doc["aliases"]:
        assert R.short(name) == rows[addr]["name"]
    assert len(doc["aliases"]) == len(rows)+2
    for addr in (0x2dd30f0, 0x2631340):
        assert len({name for at, name in doc["aliases"] if at == addr}) == 2
    nested = set()
    for addr, row in rows.items():
        for r, k, v, dest in row["operands"]:
            if r["kind"] == 4:
                if dest == 0x63f0a50:
                    assert v == "_Unwind_Resume"
                elif dest != PARENT:
                    assert v == rows[dest]["name"]
                    nested.add(dest)
            if dest == 0x64e4d08:
                assert v == doc["hex_gap"]["symbol"]
    assert nested == HELPERS | NESTED
    print("PLT32 graph, memcpy and unwind imports checked. Hex GOT target 398 vs 558 remains open.")


def check_arm(route, rec, blob):
    assert route["start"] == rec["start"] == START
    assert route["child"].find("MultiSigAction$GT$9serialize") > 0
    assert R.short(route["child"]) == rec["symbol"]
    assert "..Action$GT$9serialize" in route["caller"]
    assert route["size"] == 10570 and len(image.body(PARENT)) == 10613
    assert image.operand(PARENT, 29) == TABLE
    arm = TABLE + int.from_bytes(image.at(TABLE + 52*4, 4), "little", signed=True)
    assert arm + 102 == PARENT + 9565
    assert image.operand(PARENT, 9565) == START
    assert route["field"] == 9522 and image.operand(PARENT, 9522) != START
    node = image.at(arm, 106)
    src = bytes.fromhex(route["source_block"])
    assert len(src) == 106 and node.hex() == route["block"]
    assert node[:4] == bytes.fromhex("4883c608") and node[101] == 0xe8
    slots = {p+j for p in (7, 28, 49, 70, 102) for j in range(4)}
    assert all(src[i] == node[i] for i in range(106) if i not in slots)
    keys = ("Action", "MultiSig", "type", "multiSig")
    assert route["keys"] == [[9427+i*21, s.encode().hex()] for i, s in enumerate(keys)]
    for i, s in enumerate(keys):
        off = 7 + 21*i
        assert R.refers(image, arm, off, ("bytes", s.encode().hex()))
        assert not R.refers(image, arm, off, ("bytes", s.swapcase().encode().hex()))
        assert node[off+14:off+18] == len(s).to_bytes(4, "little")
    control = bytes.fromhex(route["control"])
    assert len(control) == 1176 and len(control) != len(blob)
    assert not U.same_text(control, bytes(len(control)), image.body(START))
    print(hex(PARENT), "arm 52", hex(arm), "call", hex(arm+101), "shared Address control", len(control))


def check(doc, blob):
    print(R.SHA)
    assert doc["target_sha256"] == R.SHA and len(blob) == 1205
    rec, = doc["records"]
    route, = doc["routes"]
    check_arm(route, rec, blob)
    assert rec["source_offset"] == 0 and rec["end"] == START+1205
    assert rec["basis"] == "literals" and R.digest(blob) == rec["source_body_sha256"]
    R.measure(image, [rec], blob)
    rows = {r["start"]: r for r in doc["details"]}
    assert len(doc["details"]) == 13 and set(rows) == HELPERS | NESTED | {START}
    check_links(doc, rows)
    assert set(doc["gaps"]) == {hex(PARENT)}
    gap = doc["gaps"][hex(PARENT)]
    assert gap["size"] == route["size"] and gap["sha256"] == route["sha256"]
    assert gap["name"] == R.short(route["caller"])
    assert rows[START]["name"] == rec["symbol"]
    frames = U.Frames(D.read_target(D.NODE.read_bytes()))
    reached = set()
    for addr, row in rows.items():
        body = blob if addr == START else bytes.fromhex(row["body"])
        target = image.body(addr)
        assert image.ends[addr] == addr + len(body)
        assert R.digest(body) == row["source"] and R.digest(target) == row["target"]
        args = [bytes.fromhex(row[k]) if row[k] else None for k in ("cie", "cfi", "lsda")]
        delta = U.compare(frames.get(addr), frames.read, *args)
        assert delta == 0
        fields = [f for f, *_ in row["operands"]]
        if addr == START:
            assert rec["relocations"] == fields
            assert rec["refers"] == [[k, v] for _, k, v, _ in row["operands"]]
        for f, k, v, dest in row["operands"]:
            pos = f["offset"]
            assert f["width"] == 4 and f["addend"] == -4 and image.operand(addr, pos) == dest
            if k == "bytes":
                assert f["kind"] == 2 and R.refers(image, addr, pos, (k, v))
                assert not R.refers(image, addr, pos, (k, "00"+v[2:]))
            elif addr == START:
                assert k == "symbol" and f["kind"] == 4 and body[pos-1] == 0xe8
                assert v == (gap if dest == PARENT else rows[dest])["name"]
                reached.add(dest)
            elif addr == 0x25e8bf0:
                if v == "memcpy":
                    assert dest == 0x64df508 and f["kind"] == 9
                else:
                    assert dest == 0x231e050 and rows[dest]["name"] == v and f["kind"] == 4
        result = R.compare(body, target, fields)
        assert result == row["result"] and result["relocation_qualified"]
        print(hex(addr), len(body), "raw", result["raw_equal_bytes"], "fixed",
              result["equal_non_relocation_bytes"], "CFI delta", delta, "LSDA bytes", len(args[2] or b""))
    assert reached == HELPERS | {PARENT}
    assert image.operand(START, 812) == PARENT
    assert image.operand(START, 691) == 0x24a5850 and "MultiSigUser" in rows[0x24a5850]["name"]
    assert image.operand(START, 752) == 0x2425640 and "OuterSigner" in rows[0x2425640]["name"]
    fields = rec["relocations"]
    for i in (0, 108, 811, 1204):
        bad = bytearray(blob)
        bad[i] ^= 1
        assert not R.compare(bad, image.body(START), fields)["relocation_qualified"]
    assert not U.same_text(blob[:-1], bytes(len(blob)), image.body(START))
    # Same outer bytes, different symbol placements. Require an independent helper match.
    assert (PREV / "bodies.bin").read_bytes() == blob
    twin = doc["twin"]
    assert twin["start"] == UPPER and twin["target"] == R.digest(image.body(UPPER))
    assert twin["result"] == R.compare(blob, image.body(UPPER), fields)
    assert twin["destinations"] == [image.operand(UPPER, f["offset"]) for f in fields]
    assert all(image.operand(START, f["offset"]) != image.operand(UPPER, f["offset"])
               for f in fields if f["kind"] == 4)
    for off in (109, 133, 666, 731, 792):
        assert image.operand(START, off) == 0x25e8bf0 and image.operand(UPPER, off) == 0x41c6610
    assert len(image.body(0x25e8bf0)) == 650 and len(image.body(0x41c6610)) == 532
    print("Distinct write_str 650 vs 532, recursive call, literals and corruption controls passed.")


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
        ms.register(doc["records"])
