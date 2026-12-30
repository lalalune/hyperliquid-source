"""RE-005 #3912. Compare the recursive MultiSig writer and its dispatcher arm."""
import argparse
import json
import runpy
from pathlib import Path

from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("run with assertions enabled")
HERE = Path(__file__).resolve().parent
PACKETS = Path("research/work-items")
ms = runpy.run_path(str(PACKETS / "RE-005-i3912-multisig-owned-rmp/check.py"))
R, U, D = ms["R"], ms["U"], ms["D"]
image = R.Image(R.NODE.read_bytes())
frames = U.Frames(D.read_target(D.NODE.read_bytes()))
START, PARENT, TABLE = 0x4d920b0, 0x4d86d80, 0x914994
SIGNER = 0x57d63f0
STR = 0x57cf5d0
CALLS = {109: STR, 133: STR, 325: 0x4e1c4b0, 442: 0x52f3200, 666: STR,
         691: 0x537f780, 731: STR, 752: SIGNER, 788: STR, 809: PARENT,
         **dict.fromkeys((898, 934, 970, 1007, 1043, 1080, 1113, 1149, 1186), 0x5963a10)}
KEYS = {201: "signatureChainId", 423: "UnvalidatedCollection", 653: "multiSigUser",
        718: "outerSigner", 775: "action"}


def stable(name):
    # ThinLTO promotes locals with a module ID that varies with the build path.
    base, sep, suffix = name.rpartition(".llvm.")
    return base if sep and suffix.isdecimal() else name


def frame(path, symbol, body, addr):
    (_, raw, _, cie, cfi, lsda), = [
        row for row in U.object_frames(ms["OBJ"].Object(path.read_bytes()), {len(body)})
        if row[0] == symbol]
    assert raw == body
    delta = U.compare(frames.get(addr), frames.read, cie, cfi, lsda)
    return dict(cie=cie.hex(), cfi=cfi.hex(), lsda=(lsda or b"").hex(), padding=delta)


def arm(code, links, off, child):
    block = code[off-102:off+4]
    target = image.body(PARENT)[9464:9570]
    mask = set()
    for i, text in enumerate(("Action", "MultiSig", "type", "multiSig")):
        pos = 7 + i*21
        ref = ("bytes", text.encode().hex())
        assert (dict(offset=off-102+pos, kind=2, width=4, addend=-4), ref) in links
        assert R.refers(image, PARENT+9464, pos, ref)
        assert target[pos+14:pos+18] == len(text).to_bytes(4, "little")
        mask.update(range(pos, pos+4))
    assert (dict(offset=off, kind=4, width=4, addend=-4), ("symbol", child)) in links
    mask.update(range(102, 106))
    assert len(block) == 106 and all(a == b or i in mask for i, (a, b) in enumerate(zip(block, target)))
    return block.hex()


def collect(root, units):
    fs = ms["objects"](root / units / "distinct")
    child, = [s for s, (_, b, _) in fs.items()
              if "MultiSigAction$GT$9serialize" in s and len(b) == 1199]
    _, body, links = fs[child]
    parent, = [v for r, (k, v) in links if r["offset"] == 809 and k == "symbol"]
    assert "..Action$GT$9serialize" in parent
    _, code, refs = fs[parent]
    off, = [r["offset"] for r, w in refs if w == ("symbol", child)]
    assert (len(code), off) == {"14": (10569, 9521), "24": (10614, 9566)}[units]
    route = arm(code, refs, off, child)
    records, blob = R.records(image, {START: ((child, body, links), "literals")}, b"")
    assert blob == body
    # Follow compiled symbol identities. Stop at the dispatcher's other arms.
    todo = [(START, child)]
    seen, matches, gaps = set(), [], []
    while todo:
        addr, sym = todo.pop()
        if (addr, sym) in seen:
            continue
        seen.add((addr, sym))
        path, b, fields = fs[sym]
        target = image.body(addr)
        item = dict(start=addr, symbol=stable(sym), source=R.digest(b), size=len(b),
                    target=R.digest(target), target_size=len(target))
        if len(b) != len(target):
            gaps.append(item)
            continue
        rels = [r for r, _ in fields]
        result = R.compare(b, target, rels)
        assert result["relocation_qualified"], hex(addr)
        meta = frame(path, sym, b, addr)
        if addr == START:
            assert not meta["lsda"] and meta["padding"] == 0
        operands = []
        for r, (kind, value) in fields:
            pos = r["offset"]
            dest = image.operand(addr, pos)
            assert r["width"] == 4 and r["addend"] == -4
            assert R.refers(image, addr, pos, (kind, value)) is not False
            if addr != PARENT and r["kind"] == 4:
                if dest == 0x63f0a50:
                    assert value == "_Unwind_Resume"
                else:
                    assert kind == "symbol" and value in fs
                    todo.append((dest, value))
            if addr != PARENT:
                operands.append([r, kind, stable(value) if kind == "symbol" else value, dest])
        matches.append(dict(item, frame=meta, result=result, operands=operands))
        print(units, hex(addr), len(b), result["raw_equal_bytes"],
              result["equal_non_relocation_bytes"], "CFI padding", meta["padding"],
              "LSDA", len(meta["lsda"])//2)
    expected = {SIGNER, 0x53d72b0, PARENT if units == "14" else STR}
    assert {g["start"] for g in gaps} == expected
    print(units, "extent gaps", sorted(set((hex(g["start"]), g["size"], g["target_size"]) for g in gaps)))
    return records, blob, dict(caller=parent, field=off, arm=route, matches=matches, gaps=gaps)


def signer():
    path = PACKETS / "RE-002-i3929-serde-prim-vendor-wave1"
    doc = json.loads((path / "census.json").read_bytes())
    assert doc["target_sha256"] == R.SHA
    row, = [r for r in doc["records"] if r["start"] == SIGNER]
    assert "primitive_types..H160" in row["source_symbol"]
    b = (path / "bodies.bin").read_bytes()[row["source_offset"]:][:90]
    assert R.digest(b) == row["source_body_sha256"]
    assert R.compare(b, image.body(SIGNER), row["relocations"])["relocation_qualified"]
    assert image.operand(SIGNER, 51) == image.operand(0x537f780, 63) == 0x64e4d08
    assert image.operand(SIGNER, 62) == image.operand(0x537f780, 74) == STR
    with R.NODE.open("rb") as f:
        elf = ELFFile(f)
        rel, = [r for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                if r["r_offset"] == 0x64e4d08]
        assert rel["r_info_type"] == 8 and rel["r_addend"] == 0x2eabb50
    print("Separate H160 witness at", hex(SIGNER), "same hex GOT and write_str destinations")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    print(R.SHA)
    assert image.operand(PARENT, 29) == TABLE
    start = TABLE + int.from_bytes(image.at(TABLE+52*4, 4), "little", signed=True)
    assert start == PARENT+9464 and image.at(start+101, 1) == b"\xe8"
    assert image.operand(PARENT, 9566) == START and image.operand(PARENT, 9521) != START
    print("arm 52", hex(start), "call", hex(start+101))
    rec, body, first = collect(args.root, "14")
    other, repeat, second = collect(args.root, "24")
    assert body == repeat and rec == other
    row, = rec
    assert row["end"] == START+1199 and len(body) == 1199
    print(R.measure(image, rec, body))
    fields = row["relocations"]
    assert len(fields) == 24 and {r["offset"] for r in fields} == CALLS.keys() | KEYS.keys()
    for r, ref in zip(fields, row["refers"], strict=True):
        pos = r["offset"]
        if pos in KEYS:
            assert r["kind"] == 2 and ref == ["bytes", KEYS[pos].encode().hex()]
            assert not R.refers(image, START, pos, ("bytes", KEYS[pos].swapcase().encode().hex()))
        else:
            assert r["kind"] == 4 and body[pos-1] == 0xe8 and ref[0] == "symbol"
            assert image.operand(START, pos) == CALLS[pos]
        assert not R.compare(body, image.body(START), [x for x in fields if x != r])["relocation_qualified"]
    signer()
    control = ms["objects"](args.root / "control/distinct")
    neg, = [b for s, (_, b, _) in control.items() if "MultiSigAction$GT$9serialize" in s and len(b) == 1170]
    assert len(neg) != len(body)
    assert len(image.body(0x3c26dd0)) == len(image.body(0x2d452c0)) == 1205
    assert not U.same_text(body[:-1], bytes(len(body)-1), image.body(START))
    mask = {r["offset"]+j for r in fields for j in range(4)}
    for i in range(len(body)):
        bad = body[:i]+bytes([body[i]^1])+body[i+1:]
        if i in mask:
            assert R.digest(bad) != row["source_body_sha256"]
        else:
            assert not R.compare(bad, image.body(START), fields)["relocation_qualified"]
    print("1170-byte control, both 1205-byte copies, truncation, 24 omitted masks, 1199 flips rejected")
    doc = dict(target_sha256=R.SHA, records=rec, control=neg.hex(), units14=first, units24=second)
    meta, blob = HERE/"comparison.json", HERE/"bodies.bin"
    if args.write:
        meta.write_text(json.dumps(doc, separators=(",", ":"))+"\n", encoding="utf-8")
        blob.write_bytes(body)
    assert json.loads(meta.read_bytes()) == doc and blob.read_bytes() == body
    if args.register:
        R.REL = HERE.relative_to(R.ROOT).as_posix()
        assert R.register(image, rec) == (1, 1199)
        pins = json.loads(Path("research/byte-windows.json").read_bytes())["evidence_sha256"]
        for path in (meta, blob):
            pins[R.REL+"/"+path.name] = R.digest(path.read_bytes())
        ms["replace_windows"](R.ROOT, {}, pins)


if __name__ == "__main__":
    main()
