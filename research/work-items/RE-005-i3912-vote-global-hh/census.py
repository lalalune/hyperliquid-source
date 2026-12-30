"""RE-005 #3912. Check the VoteGlobalAction HH field writers statically."""
import argparse
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "asset", HERE.with_name("RE-005-i3912-vote-rmp-asset") / "census.py")
asset = importlib.util.module_from_spec(spec)
spec.loader.exec_module(asset)
arms = asset.arms
unwind = asset.unwind
Image, SHA, digest, pc, compare = arms.Image, arms.SHA, arms.digest, arms.pc, arms.compare

WINDOW_PREFIX = "node115-aw-vote-global-hh-"
SPECS = {0x46767c0: (364, "json"), 0x4678210: (376, "rmp")}
# Dispatch FDE, payload call, payload FDE, variant tag load, variant method, field call.
SITES = {
    0x46767c0: [(0x36aef70, 0x36b0549, 0x46bd4e0, 0x46bd905, 0x471d200, 0x46bd964)],
    0x4678210: [(0x36b1600, 0x36b2ddf, 0x46c3d40, 0x46c42c9, 0x471cf80, 0x46c4352),
                (0x36b3f80, 0x36b575f, 0x46bae40, 0x46bb3c9, 0x471d460, 0x46bb452)],
}
OPERANDS = [
    (2, "mode_table", 0x6494410),
    (2, "Hip3BackstopLiquidatorMode", 0x7d2a0e),
    (9, "_rjem_malloc", 0x64df480),
    (2, "m", 0x7da15e),
    (9, "grow_one", 0x64e5f98),
    (9, "handle_alloc_error", 0x64df490),
    (4, "drop_in_place", 0x46ecd10),
    (9, "panic_in_cleanup", 0x64df4c0),
    (4, "drop_in_place", 0x46ecd10),
    (4, "_Unwind_Resume", 0x63f0a50),
    (9, "panic_in_cleanup", 0x64df4c0),
]
REFS = {va: dict(zip(offsets, OPERANDS, strict=True)) for va, offsets in (
    (0x46767c0, [31, 52, 91, 177, 214, 312, 325, 333, 346, 354, 360]),
    (0x4678210, [35, 55, 94, 180, 216, 326, 339, 347, 358, 366, 372]))}


def check_unwind(left, right):
    # Compare frame encodings separately from the two referenced routines.
    for key, skip in (("cie", set(range(19, 23))), ("fde", set(range(4, 12)) | set(range(17, 21))),
                      ("lsda", set())):
        a, b = (bytes.fromhex(x[key]) for x in (left, right))
        assert len(a) == len(b) and all(a[i] == v for i, v in enumerate(b) if i not in skip)
    assert (left["personality_size"], right["personality_size"]) == (1439, 1424)


def callers(node, va):
    sites = []
    pretty = va == 0x46767c0
    for dispatcher, site, arm, tag, variant, field in SITES[va]:
        start = site - (95 if pretty else 101)
        assert dispatcher <= start and site+5 <= node.frames[dispatcher]["end"]
        block = node.read(start, site+5-start)
        assert block[-5] == 0xe8 and pc(block, start, len(block)-4) == arm
        offsets = (4, 24, 45, 66) if pretty else (4, 25, 46, 67)
        for k, text in zip(offsets, (b"Action", b"VoteGlobal", b"type", b"VoteGlobalAction")):
            assert block[k:k+3].hex() == "488d05"
            assert node.read(pc(block, start, k+3), len(text)) == text
            pos = k + (16 if pretty and k == 4 else 17)
            assert int.from_bytes(block[pos:pos+4], "little") == len(text)
        assert arm <= tag and field+5 <= node.frames[arm]["end"]
        head = node.read(arm, 42 if pretty else 53)
        if pretty:
            assert head[7:29].hex() == "4889fb488b074883e814b94d000000480f43c8488d05"
            assert head[33:].hex() == "48630c884801c1ffe1"
            table = pc(head, arm, 29)
        else:
            assert head[15:40].hex() == "4989f6488b0e4883e914ba4d000000480f43d14889fb488d0d"
            assert head[44:].hex() == "486314914801caffe2"
            table = pc(head, arm, 40)
        entry = node.read(table + 80*4, 4)
        dest = table + int.from_bytes(entry, "little", signed=True)
        assert dest == (tag if pretty else tag-10)
        if not pretty:
            assert node.read(dest, 10).hex() == "49bf0400000000000080"
        code = node.read(tag, field+5-tag)
        assert code[:3].hex() == "4c8d0d" and node.read(pc(code, tag, 3), 2) == b"HH"
        off = 16 if pretty else 17
        assert code[off-4:off+1].hex() == "6a046a02e8" and pc(code, tag, off+1) == variant
        assert code[:-5].endswith(bytes.fromhex("8b7348488d7c2408" if pretty else
                                          "418b56484889e7488d742458"))
        assert code[-5] == 0xe8 and pc(code, tag, len(code)-4) == va
        sites.append(dict(dispatcher=node.frames[dispatcher], site=site, block=block.hex(),
                          arm=node.frames[arm], head=head.hex(), table=table, entry=entry.hex(),
                          variant=variant, tag=tag, code=code.hex(), field=field))
    return sites


def mode_table(im, dst):
    entries = [im.relative[dst + 8*i] for i in range(3)]
    assert b"".join(im.read(a, 1) for a in entries) == b"exd"
    return entries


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
        if name == "mode_table":
            assert "switch.table" in row["symbol"]
            item.update(entries=mode_table(im, dst), names=["e", "x", "d"])
        elif kind == 2:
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
            if "tagged_arm_rmp15serialize_field" in s.name and s["st_size"] == size]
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
    records, blob = [], bytearray()
    for va, (size, mode) in SPECS.items():
        im = Image(folder / mode / "tagged_arm_rmp")
        start, symbol, raw, rows = candidate(folder / mode, im, size)
        target = node.body(va)
        assert len(target) == len(raw) == len(im.body(start)) == size
        assert compare(im.body(start), target, rows)["relocation_qualified"]
        control = folder / (mode + "-control")
        ci = Image(control / "tagged_arm_rmp")
        ca, cs, bad, cr = candidate(control, ci, size)
        assert len(ci.body(ca)) == size
        negative = dict(body=bad.hex(), relocations=cr, symbol=cs, comparison=compare(bad, target, cr))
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
            control=negative, helpers=helpers))
        blob.extend(raw)
    return bytes(blob), dict(target_sha256=SHA, records=records)


def verify(node, blob, doc):
    assert doc["target_sha256"] == SHA and len(blob) == 740
    # A corrupted table can leave all .text bytes intact.
    from types import SimpleNamespace
    table = 0x6494410
    for i in range(3):
        altered = dict(node.relative)
        altered[table + 8*i] = node.relative[table + 8*((i+1) % 3)]
        try:
            mode_table(SimpleNamespace(read=node.read, relative=altered), table)
        except AssertionError:
            continue
        raise AssertionError("accepted an incorrect mode name")
    print("Three redirected mode table entries rejected")
    offset = 0
    for va, r in zip(SPECS, doc["records"], strict=True):
        size = SPECS[va][0]
        target, rows = node.body(va), r["relocations"]
        raw = blob[offset:offset+size]
        assert r["start"] == va and r["end"] == va+size and r["source_offset"] == offset
        offset += size
        assert r["target_body_sha256"] == digest(target) and r["source_body_sha256"] == digest(raw)
        assert references(node, va, rows, va) == r["bindings"] and callers(node, va) == r["callers"]
        assert unwind(node, va) == r["unwind"]
        check_unwind(r["unwind"], r["compiled_unwind"])
        m = compare(raw, target, rows)
        assert m == r["comparison"] and m["relocation_qualified"]
        print(hex(va), m["raw_equal_bytes"], "of", size, "raw,", m["equal_non_relocation_bytes"],
              "of", size-44, "outside RELA, CFI and", len(r["unwind"]["lsda"])//2, "LSDA bytes equal")
        print("Calls", [hex(c["field"]) for c in r["callers"]])
        for addr, h in r["helpers"].items():
            assert h["target_sha256"] == digest(node.body(int(addr, 16)))
            print(addr, "target", h["target_length"], "compiled", h["compiled_length"],
                  "differences", h.get("non_reloc_diffs", "extent mismatch"))
        control = r["control"]
        negative = compare(bytes.fromhex(control["body"]), target, control["relocations"])
        assert negative == control["comparison"] and not negative["relocation_qualified"]
        diffs = negative["non_relocation_difference_offsets"]
        pretty = size == 364
        assert (len(diffs), diffs[0]) == ((43, 137) if pretty else (45, 140))
        print("Direct tuple control", len(diffs), "differences from", diffs[0])
        none, join, null, room = (20, 137, 98, 202) if pretty else (24, 140, 101, 204)
        assert target[none-3:none+4].hex() == "037504b10eeb" + bytes([join-none-4]).hex()
        assert target[join-2:join].hex() == "b10f"
        assert target[null:null+2].hex() == "0f84"
        assert pc(target, va, null+2) == va + (300 if pretty else 314)
        assert target[room:room+2].hex() == "750e" and room+16 == list(REFS[va])[4]+4
        assert r["linked"][0]["names"] == r["bindings"][0]["names"]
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
        windows.append(dict(id=WINDOW_PREFIX + "%x" % va, label="VoteGlobalAction HH, serde buffered optional Hip3BackstopLiquidatorMode",
            target="node115", component="action-wire", dependency="vendored-crates", start=va, end=r["end"],
            target_body_sha256=r["target_body_sha256"], evidence=evidence,
            source=dict(path=source, encoding="binary", offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
            source_kind="vendored serde 1.0.229 rebuild, rustc 1.95.0 ThinLTO",
            boundary_basis="Complete node #115 .text FDE and equal symbol extent, CFI and LSDA equal. VoteGlobalAction HH sites in census. Placement and helper differences in census.",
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
