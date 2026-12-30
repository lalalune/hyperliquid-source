"""RE-005 #3912. Check the VoteGlobalAction MessagePack Option<AssetWire> writer statically."""
import argparse
import importlib.util
import json
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "pretty", HERE.with_name("RE-005-i3912-vote-global-asset") / "census.py")
pretty = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pretty)
arms = pretty.arms
Image, SHA, digest, pc, compare = arms.Image, arms.SHA, arms.digest, arms.pc, arms.compare

WINDOW_PREFIX = "node115-aw-vote-rmp-asset-"
VA, FIELD = 0x4670210, 0x46744f0
SPECS = {VA: (250, "asset")}
REFS = {
    VA: {
        29: (9, "_rjem_malloc", 0x64df480),
        78: (2, "AssetWire", 0x7db4ea),
        105: (9, "_rjem_malloc", 0x64df480),
        182: (9, "handle_alloc_error", 0x64df490),
        200: (9, "handle_alloc_error", 0x64df490),
        213: (4, "drop_in_place", 0x46ecd10),
        221: (9, "panic_in_cleanup", 0x64df4c0),
        232: (4, "drop_in_place", 0x46ecd10),
        240: (4, "_Unwind_Resume", 0x63f0a50),
        246: (9, "panic_in_cleanup", 0x64df4c0),
    },
    FIELD: {
        28: (4, "AssetWire", VA),
        111: (9, "grow_one", 0x64e5f90),
        204: (4, "drop_in_place", 0x46ecd10),
        212: (4, "_Unwind_Resume", 0x63f0a50),
        218: (9, "panic_in_cleanup", 0x64df4c0),
    },
}
# Imported in a private module instance for these two binding profiles.
pretty.REFS = REFS
references = pretty.references


def callers(node, va):
    sites = []
    for arm, table, start, ctor in (
        (0x46bae40, 0x7d71e4, 0x46bc8ec, 0x471cd40),
        (0x46c3d40, 0x7d7904, 0x46c57ec, 0x471c8e0),
    ):
        dispatch = node.read(arm, 53)
        assert dispatch[15:40].hex() == "4989f6488b0e4883e914ba4d000000480f43d14889fb488d0d"
        assert pc(dispatch, arm, 40) == table and dispatch[44:].hex() == "486314914801caffe2"
        entry = node.read(table + 26*4, 4)
        assert table + struct.unpack("<i", entry)[0] == start
        assert arm <= start < start+180 <= node.frames[arm]["end"]
        block = node.read(start, 180)
        assert block[:13].hex() == "49bf0400000000000080488d15"
        assert node.read(pc(block, start, 13), 1) == b"B"
        assert block[20:25].hex() == "b901000000"
        assert block[50:54].hex() == "498d5610"
        for offset, callee in [(28, ctor), (144, 0x46749d0), (175, FIELD)]:
            assert block[offset] == 232 and pc(block, start, offset+1) == callee
        assert block[149:155].hex() == "4c393c240f85"
        assert block[159:167].hex() == "418b5608418b4e0c"
        sites.append(dict(frame=node.frames[arm], selector=dispatch.hex(), table=table,
                          entry=entry.hex(), start=start, block=block.hex(), call=start+175))
    field = node.body(FIELD)
    assert field[23:28].hex() == "89d689cae8" and pc(field, FIELD, 28) == va
    assert field[32:39].hex() == "807c24401c7513"
    text = node.elf.get_section_by_name(".text")
    data, base = text.data(), text["sh_addr"]
    matches, pos = [], -1
    while (pos := data.find(b"\xe8", pos+1, len(data)-4)) != -1:
        if base+pos+5+struct.unpack_from("<i", data, pos+1)[0] == va:
            matches.append(base+pos)
    assert matches == [0x467450b]
    return dict(sites=sites, direct_candidates=matches, field=node.frames[FIELD])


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
    # TType base is 33 bytes after the offset byte. Include the empty filter at TType.
    lsda = im.read(frame["lsda"], 37)
    assert lsda[:5].hex() == "ff9b21011d" and lsda[34:] == bytes.fromhex("7f0000")
    return dict(cie=cie.hex(), fde=fde.hex(), lsda=lsda.hex(), frame=frame,
                personality_slot=slot, personality=personality,
                personality_size=len(im.body(personality)), personality_sha256=digest(im.body(personality)))


def check_unwind(left, right):
    for key, skip in (("cie", set(range(19, 23))), ("fde", set(range(4, 12)) | set(range(17, 21))),
                      ("lsda", set())):
        a, b = (bytes.fromhex(x[key]) for x in (left, right))
        assert len(a) == len(b) and all(a[i] == v for i, v in enumerate(b) if i not in skip)
    assert (left["personality_size"], right["personality_size"]) == (1439, 1439)


def candidate(folder, im, size):
    sym, = [s for s in pretty.symbols(im, "Option")
            if "ContentSerializer" in s.name and s["st_size"] == size]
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


def drop_edges(node, helper, linked, body):
    # Keep all fifteen intra-section calls unmasked. Follow the actual
    # destinations in both images before comparing the nested callee.
    import capstone
    va, nested = 0x46ecd10, 0x3d90d10
    assert linked["name"] == "drop_in_place" and digest(body) == linked["sha256"]
    source = linked["destination"]
    outer, inner = node.body(va), node.body(nested)
    offsets = []
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for ins in cs.disasm(outer, va):
        if ins.bytes[0] == 0xe8 and ins.size == 5:
            k = ins.address - va
            if pc(outer, va, k+1) == nested:
                assert body[k] == inner[k] == 0xe8
                assert pc(body, source, k+1) == source and pc(inner, nested, k+1) == nested
                offsets.append(k)
    assert len(offsets) == 15
    diffs = [i for k in offsets for i in (k+2, k+3)]
    assert compare(body, outer, helper["relocations"])["non_relocation_difference_offsets"] == diffs
    assert diffs == helper["non_reloc_diffs"]
    result = compare(body, inner, helper["relocations"])
    assert result["relocation_qualified"]
    return dict(compiled=body.hex(), call_offsets=offsets, nested=node.frames[nested],
                nested_sha256=digest(inner), linked_to_nested=result)


def rebuild(node, folder):
    control = Image(folder / "control/tagged_arm_rmp")
    bad, symbol, negative, rels = candidate(folder / "control", control, 250)
    assert "Unvalidated" in symbol and len(control.body(bad)) == 250
    name = pc(control.body(bad), bad, 78)
    assert control.read(name, 11) == b"Unvalidated"
    rejected = dict(symbol=symbol, raw=negative.hex(), relocations=rels,
                    literal="Unvalidated", comparison=compare(negative, node.body(VA), rels))
    wrong, label, same, operands = pretty.candidate(folder / "control", control, 222)
    assert "Unvalidated" in label and pc(control.body(wrong), wrong, 28) == bad
    assert compare(control.body(wrong), node.body(FIELD), operands)["relocation_qualified"]
    rejected["parent"] = dict(symbol=label, raw_sha256=digest(same), relocations=operands,
                              linked=wrong, callee=bad, literal_address=name)
    records, blob = [], bytearray()
    for va, (size, mode) in SPECS.items():
        im = Image(folder / mode / "tagged_arm_rmp")
        start, symbol, raw, rows = candidate(folder / mode, im, size)
        assert "AssetWire" in symbol
        # The existing caller is only a cross-check. Follow its actual call in each link.
        parent, label, buf, operands = pretty.candidate(folder / mode, im, 222)
        assert "AssetWire" in label and buf == same
        assert pc(im.body(parent), parent, 28) == start
        assert compare(im.body(parent), node.body(FIELD), operands)["relocation_qualified"]
        context = dict(symbol=label, raw=buf.hex(), relocations=operands,
                       comparison=compare(buf, node.body(FIELD), operands),
                       bindings=references(node, FIELD, operands, FIELD),
                       linked=references(im, parent, operands, FIELD))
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
            caller_context=context, helpers=helpers,
            drop=drop_edges(node, helpers["0x46ecd10"], linked[5],
                            im.body(linked[5]["destination"]))))
        blob.extend(raw)
    return bytes(blob), dict(target_sha256=SHA, records=records, control=rejected)


def verify(node, blob, doc):
    assert doc["target_sha256"] == SHA and len(blob) == 250
    control = doc["control"]
    negative = bytes.fromhex(control["raw"])
    assert len(negative) == len(blob) and control["literal"] == "Unvalidated"
    rejected = compare(negative, node.body(VA), control["relocations"])
    assert rejected == control["comparison"] and not rejected["relocation_qualified"]
    assert rejected["non_relocation_difference_offsets"] == [90]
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
        drop = r["drop"]
        assert drop == drop_edges(node, r["helpers"]["0x46ecd10"], r["linked"][5],
                                  bytes.fromhex(drop["compiled"]))
        print("Content drop offsets calling 0x3d90d10", drop["call_offsets"])
        ctx = r["caller_context"]
        parent = control["parent"]
        assert parent["raw_sha256"] == digest(bytes.fromhex(ctx["raw"]))
        assert "Unvalidated" in parent["relocations"][0]["symbol"]
        assert compare(bytes.fromhex(ctx["raw"]), node.body(FIELD),
                       parent["relocations"])["relocation_qualified"]
        metrics = compare(bytes.fromhex(ctx["raw"]), node.body(FIELD), ctx["relocations"])
        assert metrics == ctx["comparison"] and metrics["relocation_qualified"]
        assert references(node, FIELD, ctx["relocations"], FIELD) == ctx["bindings"]
        print("Field context only", metrics["raw_equal_bytes"], "raw of 222")
        assert unwind(node, va) == r["unwind"]
        check_unwind(r["unwind"], r["compiled_unwind"])
        m = compare(raw, target, rows)
        assert m == r["comparison"] and m["relocation_qualified"]
        print(hex(va), m["raw_equal_bytes"], "of", size, "raw,", m["equal_non_relocation_bytes"],
              "of", size-4*len(rows), "outside RELA, CFI and", len(r["unwind"]["lsda"])//2, "LSDA bytes equal")
        print("Calls", [hex(c["call"]) for c in r["callers"]["sites"]])
        for addr, h in r["helpers"].items():
            assert h["target_sha256"] == digest(node.body(int(addr, 16)))
            print(addr, "target", h["target_length"], "compiled", h["compiled_length"],
                  "differences", h.get("non_reloc_diffs", "extent mismatch"))
        assert target[7:16].hex() == "83fe010f858f000000"
        assert target[16:22].hex() == "c60303895304"
        assert target[72:78].hex() == "c60313488d0d"
        assert target[144:147].hex() == "c6030f" and target[159:162].hex() == "c6030e"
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
        windows.append(dict(id=WINDOW_PREFIX + "%x" % va, label="VoteGlobalAction MessagePack, buffered Option<AssetWire>",
            target="node115", component="action-wire", dependency="vendored-crates", start=va, end=r["end"],
            target_body_sha256=r["target_body_sha256"], evidence=evidence,
            source=dict(path=source, encoding="binary", offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
            source_kind="vendored serde 1.0.229 rebuild, rustc 1.95.0 ThinLTO",
            boundary_basis="Complete node #115 .text FDE and equal symbol extent, CFI and LSDA equal. VoteGlobalAction B tuple sites in census. Placement and helper differences in census.",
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
