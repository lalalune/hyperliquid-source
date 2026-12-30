"""RE-005 #3912. Check the VoteGlobalAction tuple optional AssetWire writer statically."""
import argparse
import importlib.util
import json
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "arms", ROOT / "research/work-items/RE-005-i3912-tagged-order-arms/census.py")
arms = importlib.util.module_from_spec(spec)
spec.loader.exec_module(arms)
Image, SHA, digest, pc, compare = arms.Image, arms.SHA, arms.digest, arms.pc, arms.compare

WINDOW_PREFIX = "node115-aw-vote-global-asset-"
VA = 0x4675a10
SPECS = {VA: (386, "asset")}
REFS = {VA: {
    52: (9, "_rjem_malloc", 0x64df480),
    94: (2, "AssetWire", 0x7db4ea),
    124: (9, "_rjem_malloc", 0x64df480),
    206: (9, "grow_one", 0x64e5f90),
    293: (9, "handle_alloc_error", 0x64df490),
    311: (9, "handle_alloc_error", 0x64df490),
    326: (4, "drop_in_place", 0x46ecd10),
    334: (9, "panic_in_cleanup", 0x64df4c0),
    347: (4, "drop_in_place", 0x46ecd10),
    355: (9, "panic_in_cleanup", 0x64df4c0),
    368: (4, "drop_in_place", 0x46ecd10),
    376: (4, "_Unwind_Resume", 0x63f0a50),
    382: (9, "panic_in_cleanup", 0x64df4c0),
}}
SITES = {"B": 0x46be887}


def callers(node, va):
    arm, dispatcher, call = 0x46bd4e0, 0x36aef70, 0x36b0549
    start = call - 95
    assert dispatcher <= start and call+5 <= node.frames[dispatcher]["end"]
    block = node.read(start, 100)
    assert block[-5] == 0xe8 and pc(block, start, 96) == arm
    for k, text in zip((4, 24, 45, 66), (b"Action", b"VoteGlobal", b"type", b"VoteGlobalAction")):
        assert block[k:k+3].hex() == "488d05"
        assert node.read(pc(block, start, k+3), len(text)) == text
        pos = k + (16 if k == 4 else 17)
        assert int.from_bytes(block[pos:pos+4], "little") == len(text)
    dispatch = node.read(arm, 42)
    assert dispatch[7:29].hex() == "4889fb488b074883e814b94d000000480f43c8488d05"
    assert dispatch[33:].hex() == "48630c884801c1ffe1"
    table = pc(dispatch, arm, 29)
    assert table == 0x7d73ac
    neighbors = node.read(table+25*4, 12)
    for delta, tag in zip(struct.unpack("<iii", neighbors), "ABC", strict=True):
        site = table + delta
        assert arm <= site < node.frames[arm]["end"]
        ins = node.read(site, 7)
        assert ins[:3].hex() == "488d15" and node.read(pc(ins, site, 3), 1) == tag.encode()
        assert (site == SITES["B"]) == (tag == "B")
    text = node.elf.get_section_by_name(".text")
    data, base = text.data(), text["sh_addr"]
    matches, pos = [], -1
    while (pos := data.find(b"\xe8", pos+1, len(data)-4)) != -1:
        if base+pos+5+struct.unpack_from("<i", data, pos+1)[0] == va:
            matches.append(base+pos)
    assert matches == [0x46bf08b]
    sites = {}
    for tag, site in SITES.items():
        code = node.read(site, 107)
        assert code[:3].hex() == "488d15" and code[12] == 0xb9
        length = int.from_bytes(code[13:17], "little")
        assert node.read(pc(code, site, 3), length) == tag.encode()
        assert code[17] == 0xe8 and pc(code, site, 18) == 0x471cb10
        assert code[93] == 0xe8 and code[98:103].hex() == "4885c00f84"
        assert code[39:43].hex() == "488d7310"
        assert pc(code, site, 94) == 0x4674d10
        second = pc(code, site, 103)
        assert second+11 == matches[0]
        assert arm <= site < second and second+16 <= node.frames[arm]["end"]
        tail = node.read(second, 16)
        assert tail[:12].hex() == "8b73088b530c488d7c2408e8" and pc(tail, second, 12) == va
        sites[tag] = dict(load=site, first=pc(code, site, 94), second=second+11,
                          code=code.hex(), success=tail.hex())
    return dict(dispatcher=node.frames[dispatcher], call=call, block=block.hex(),
                payload=node.frames[arm], sites=sites, direct_candidates=matches,
                selector=dispatch.hex(), jump_table=table, slots_25_to_27=neighbors.hex())


def unwind(im, va):
    frame = im.frames[va]
    def record(addr):
        return im.read(addr, 4 + int.from_bytes(im.read(addr, 4), "little"))
    c, f = frame["cie"], frame["fde"]
    cie, fde = record(c), record(f)
    assert cie[9:14] == b"zPLR\0" and cie[18] == 0x9b and cie[23:25] == b"\x1b\x1b"
    slot = pc(cie, c, 19) - 4
    personality = im.relative[slot]
    assert int.from_bytes(fde[12:16], "little") == len(im.body(va)) and fde[16] == 4
    assert pc(fde, f, 17) - 4 == frame["lsda"]
    assert pc(fde, f, 8) - 4 == va
    # TType base is 45 bytes after the offset byte. Include the empty filter at TType.
    lsda = im.read(frame["lsda"], 49)
    assert lsda[:5].hex() == "ff9b2d0129" and lsda[46:] == bytes.fromhex("7f0000")
    return dict(cie=cie.hex(), fde=fde.hex(), lsda=lsda.hex(), frame=frame,
                personality_slot=slot, personality=personality,
                personality_size=len(im.body(personality)), personality_sha256=digest(im.body(personality)))


def check_unwind(left, right):
    for key, skip in (("cie", set(range(19, 23))), ("fde", set(range(4, 12)) | set(range(17, 21))),
                      ("lsda", set())):
        a, b = (bytes.fromhex(x[key]) for x in (left, right))
        assert len(a) == len(b) and all(a[i] == v for i, v in enumerate(b) if i not in skip)
    assert (left["personality_size"], right["personality_size"]) == (1439, 1424)


def references(im, va, rows, target):
    refs = REFS[target]
    body, out = im.body(va), []
    assert [r["offset"] for r in rows] == list(refs)
    for row in rows:
        k = row["offset"]
        kind, name, expected = refs[k]
        assert (row["kind"], row["width"], row["addend"]) == (kind, 4, -4)
        dst = pc(body, va, k)
        if va == target:
            assert dst == expected
        item = dict(offset=k, destination=dst, name=name)
        if kind == 2:
            assert im.read(dst, len(name)) == name.encode()
            item.update(literal=name)
        else:
            assert name in row["symbol"]
            if kind == 9:
                assert body[k-2:k].hex() == "ff15"
                dst = im.relative[dst]
                item["through_slot"] = dst
            else:
                assert body[k-1] == 0xe8
            if name == "_Unwind_Resume":
                stub = im.read(dst, 6)
                assert stub[:2].hex() == "ff25"
                slot = pc(stub, dst, 2)
                table = im.elf.get_section_by_name(".rela.plt")
                rel, = [r for r in table.iter_relocations() if r["r_offset"] == slot]
                assert rel["r_info_type"] == 7
                assert im.elf.get_section(table["sh_link"]).get_symbol(rel["r_info_sym"]).name == name
                item["jump_slot"] = slot
            else:
                item.update(length=len(im.body(dst)), sha256=digest(im.body(dst)), fde=im.frames[dst]["fde"])
        out.append(item)
    return out


def symbols(im, name):
    return [s for s in im.elf.get_section_by_name(".symtab").iter_symbols()
            if name in s.name and s["st_size"]]


def candidate(folder, im, size):
    sym, = [s for s in symbols(im, "serialize_field")
            if "SerializeTupleVariantAsMapValue" in s.name and s["st_size"] == size]
    section = ".text." + sym.name
    obj, = [arms.ELFFile(arms.BytesIO(p.read_bytes())) for p in folder.glob("*.rcgu.o")
            if (section + "\0").encode() in p.read_bytes()]
    tab = obj.get_section_by_name(".rela" + section)
    symbols_table = obj.get_section(tab["sh_link"])
    rows = []
    for r in tab.iter_relocations():
        ref = symbols_table.get_symbol(r["r_info_sym"])
        label = ref.name or obj.get_section(ref["st_shndx"]).name
        rows.append(dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                         addend=r["r_addend"], symbol=label))
    return sym["st_value"], sym.name, obj.get_section_by_name(section).data(), rows


def rebuild(node, folder):
    control = Image(folder / "control/tagged_arm_rmp")
    bad, symbol, negative, rels = candidate(folder / "control", control, 386)
    assert "Unvalidated" in symbol and len(control.body(bad)) == 386
    name = pc(control.body(bad), bad, 94)
    assert control.read(name, 11) == b"Unvalidated"
    rejected = dict(symbol=symbol, raw=negative.hex(), relocations=rels,
                    literal="Unvalidated", comparison=compare(negative, node.body(VA), rels))
    records, blob = [], bytearray()
    for va, (size, mode) in SPECS.items():
        im = Image(folder / mode / "tagged_arm_rmp")
        start, symbol, raw, rows = candidate(folder / mode, im, size)
        assert "AssetWire" in symbol
        user, = [s for s in symbols(im, "serialize_field") if "User" in s.name]
        first = node.body(0x4674d10)
        assert len(first) == 379 and user["st_size"] == 531
        target = node.body(va)
        assert len(target) == len(raw) == len(im.body(start)) == size
        assert compare(im.body(start), target, rows)["relocation_qualified"]
        refs, linked = references(node, va, rows, va), references(im, start, rows, va)
        helpers = {}
        for ref, src, row in zip(refs, linked, rows, strict=True):
            if "length" not in ref or ref["name"] == "_rjem_malloc":
                continue
            a = ref.get("through_slot", ref["destination"])
            b = src.get("through_slot", src["destination"])
            info = dict(target=hex(a), helper=ref["name"], compiled_length=src["length"])
            h, = arms.helper_checks(folder, mode, node, [info], [row]).values()
            if h["target_length"] == h["compiled_length"]:
                assert compare(im.body(b), node.body(a), h["relocations"])["non_relocation_difference_offsets"] == h["non_reloc_diffs"]
            helpers[hex(a)] = h
        records.append(dict(start=va, end=va+size, symbol=symbol, source_offset=len(blob),
            source_body_sha256=digest(raw), target_body_sha256=digest(target),
            relocations=rows, comparison=compare(raw, target, rows),
            unwind=unwind(node, va), compiled_unwind=unwind(im, start),
            callers=callers(node, va), bindings=refs, linked=linked,
            first_element=dict(target_length=len(first), compiled_length=user["st_size"],
                               target_sha256=digest(first), symbol=user.name),
            helpers=helpers))
        blob.extend(raw)
    return bytes(blob), dict(target_sha256=SHA, records=records, control=rejected)


def verify(node, blob, doc):
    assert doc["target_sha256"] == SHA and len(blob) == 386
    control = doc["control"]
    negative = bytes.fromhex(control["raw"])
    assert len(negative) == len(blob) and control["literal"] == "Unvalidated"
    rejected = compare(negative, node.body(VA), control["relocations"])
    assert rejected == control["comparison"] and not rejected["relocation_qualified"]
    assert rejected["non_relocation_difference_offsets"] == [41, 78, 108, 151, 183]
    assert all(negative[i] == 11 and blob[i] == 9 for i in rejected["non_relocation_difference_offsets"])
    print("Unvalidated control differences", rejected["non_relocation_difference_offsets"])
    offset = 0
    for va, r in zip(SPECS, doc["records"], strict=True):
        size = SPECS[va][0]
        target, rows = node.body(va), r["relocations"]
        raw = blob[offset:offset+size]
        assert r["start"] == va and r["end"] == va+size and r["source_offset"] == offset
        offset += size
        assert r["target_body_sha256"] == digest(target) and r["source_body_sha256"] == digest(raw)
        assert references(node, va, rows, va) == r["bindings"] and callers(node, va) == r["callers"]
        assert r["first_element"]["target_sha256"] == digest(node.body(0x4674d10))
        assert unwind(node, va) == r["unwind"]
        check_unwind(r["unwind"], r["compiled_unwind"])
        m = compare(raw, target, rows)
        assert m == r["comparison"] and m["relocation_qualified"]
        print(hex(va), m["raw_equal_bytes"], "of", size, "raw,", m["equal_non_relocation_bytes"],
              "of", size-4*len(rows), "outside RELA, CFI and", len(r["unwind"]["lsda"])//2, "LSDA bytes equal")
        print("Calls", [hex(c["second"]) for c in r["callers"]["sites"].values()])
        for addr, h in r["helpers"].items():
            assert h["target_sha256"] == digest(node.body(int(addr, 16)))
            print(addr, "target", h["target_length"], "compiled", h["compiled_length"],
                  "differences", h.get("non_reloc_diffs", "extent mismatch"))
        assert target[16:25].hex() == "83fe010f858a000000"
        assert target[68:74].hex() == "c60003896804"
        assert target[137:143].hex() == "c60013896804"
        assert target[159:165].hex() == "b10feb02b10e"
        assert target[192:201].hex() == "4c8b73104c3b337509"
        assert target[217:221].hex() == "48c1e106"
        assert target[260:267].hex() == "49ffc64c897310"
        mask = {k+i: k for k in REFS[va] for i in range(4)}
        for i in range(size):
            bad = bytearray(raw)
            bad[i] ^= 1
            assert compare(bad, target, rows)["relocation_qualified"] == (i in mask)
            if i in mask:
                k = mask[i]
                corrupted = bytearray(target)
                corrupted[i] ^= 1
                assert pc(corrupted, va, k) != REFS[va][k][2]
        for cut in (raw[:-1], raw + b"\0"):
            try:
                compare(cut, target, rows)
            except ValueError:
                continue
            raise AssertionError("accepted wrong size")
        print("One bit per byte tested. Masked mutations change resolved operands. Both length controls rejected.")


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    source, evidence = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, r in enumerate(records):
        va = r["start"]
        windows.append(dict(id=WINDOW_PREFIX + "%x" % va, label="VoteGlobalAction pretty JSON, serde buffered tuple optional AssetWire",
            target="node115", component="action-wire", dependency="vendored-crates", start=va, end=r["end"],
            target_body_sha256=r["target_body_sha256"], evidence=evidence,
            source=dict(path=source, encoding="binary", offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
            source_kind="vendored serde 1.0.229 rebuild, rustc 1.95.0 ThinLTO",
            boundary_basis="Complete node #115 .text FDE and equal symbol extent, CFI and LSDA equal. VoteGlobalAction B tuple site in census. Placement and helper differences in census.",
            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={source: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--builds", type=Path, nargs=2)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = Image(ROOT / "artifacts/node/115/hl-node", SHA)
    print("RE-005 #3912", SHA)
    bodies, census = HERE / "bodies.bin", HERE / "census.json"
    if args.builds:
        a, b = args.builds
        assert a.resolve() != b.resolve()
        blob, doc = rebuild(node, a)
        assert (blob, doc) == rebuild(node, b)
        print("Two builds identical", len(blob), digest(blob))
        if args.write:
            bodies.write_bytes(blob)
            census.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
        assert (blob, doc) == (bodies.read_bytes(), json.loads(census.read_text(encoding="utf-8")))
    verify(node, bodies.read_bytes(), json.loads(census.read_text(encoding="utf-8")))
