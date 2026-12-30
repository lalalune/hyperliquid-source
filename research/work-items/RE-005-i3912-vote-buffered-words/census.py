"""RE-005 #3912. Check the buffered Unvalidated word writers statically."""
import argparse
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "arms", ROOT / "research/work-items/RE-005-i3912-tagged-order-arms/census.py")
arms = importlib.util.module_from_spec(spec)
spec.loader.exec_module(arms)
Image, SHA, digest, pc, compare = arms.Image, arms.SHA, arms.digest, arms.pc, arms.compare

WINDOW_PREFIX = "node115-aw-vote-buffered-word-"
SPECS = {0x45a7a30: (285, "json"), 0x467ded0: (277, "json"), 0x467d2b0: (302, "rmp")}
OPERANDS = [
    (9, "_rjem_malloc", 0x64df480),
    (2, "Unvalidated", 0x7db279),
    (9, "grow_one", 0x64e5f98),
    (9, "handle_alloc_error", 0x64df490),
    (4, "drop_in_place", 0x46ecd10),
    (9, "panic_in_cleanup", 0x64df4c0),
    (4, "drop_in_place", 0x46ecd10),
    (4, "_Unwind_Resume", 0x63f0a50),
    (9, "panic_in_cleanup", 0x64df4c0),
]
REFS = {va: dict(zip(offsets, OPERANDS, strict=True)) for va, offsets in (
    (0x45a7a30, [49, 95, 137, 233, 246, 254, 267, 275, 281]),
    (0x467ded0, [43, 92, 134, 227, 240, 248, 259, 267, 273]),
    (0x467d2b0, [49, 99, 141, 250, 263, 271, 284, 292, 298]))}


def callers(node, va):
    def span(fde, start, end):
        assert fde <= start < end <= node.frames[fde]["end"]
        return node.read(start, end-start)

    def call(site, dst):
        assert node.read(site, 1) == b"\xe8" and pc(node.read(site, 5), site, 1) == dst

    def literal(site, prefix, value):
        b = node.read(site, 7)
        assert b[:3].hex() == prefix and node.read(pc(b, site, 3), len(value)) == value

    if va == 0x45a7a30:
        literal(0x46be4d1, "488d15", b"F")
        call(0x46be4e2, 0x471cb10)
        call(0x46be52d, 0x4675d80)
        call(0x46be53e, 0x4675050)
        literal(0x467514e, "488d05", b"GasAuctionChangeParams")
        literal(0x4675413, "488d35", b"m")
        assert node.read(0x467540f, 4).hex() == "498b4e20"
        assert node.read(0x467541d, 5).hex() == "ba01000000"
        call(0x4675422, va)
        literal(0x459fa4b, "488d05", b"RawMarginTier")
        assert node.read(0x459fa60, 8).hex() == "498b0eba0a000000"
        literal(0x459fa6d, "488d35", b"lowerBound")
        call(0x459fa74, va)
        return [dict(frame=node.frames[f], start=a, code=span(f, a, b).hex())
                for f, a, b in [(0x46bd4e0, 0x46be4d1, 0x46be543),
                                (0x4675050, 0x467514e, 0x4675427),
                                (0x459f900, 0x459fa4b, 0x459fa79)]]

    pretty = va == 0x467ded0
    profiles = [(0x46bd4e0, 0x471d200, 0x46be9cd, 0x46bdd55)] if pretty else [
        (0x46c3d40, 0x471cf80, 0x46c59c7, 0x46c48b4),
        (0x46bae40, 0x471d460, 0x46bcac7, 0x46bb9b4)]
    sites = []
    for arm, variant, gg, tt in profiles:
        for tag, start, first, key, offset in [(b"gg", gg, b"i", b"s", 8), (b"tt", tt, b"d", b"r", 32)]:
            literal(start, "4c8d0d", tag)
            method = start + (16 if pretty else 17)
            assert node.read(method-4, 4).hex() == "6a026a02"
            call(method, variant)
            prefix = "488d35" if pretty else "488d15"
            literal(start + (91 if pretty else 129), prefix, first)
            if pretty and start == tt:
                branch = 0x46bddc9
                assert node.read(branch-3, 5).hex() == "4885c00f84"
                load = pc(node.read(branch, 6), branch, 2)
                assert load == 0x46befa7
                end = branch + 6
            else:
                load = start + (113 if pretty else 164)
                end = load
            assert node.read(load, 3).hex() == ("488b53" if pretty else "498b4e")
            assert node.read(load+3, 1)[0] == offset
            literal(load+4, prefix, key)
            site = load + (16 if pretty else 19)
            call(site, va)
            sites.append(dict(arm=node.frames[arm], tag=tag.decode(), start=start, key=key.decode(),
                              variant=variant, block=span(arm, start, end).hex(), site=site,
                              field=span(arm, load, site+5).hex()))
    return sites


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
    # Include the empty filter at TType, beyond the negative action.
    head = im.read(frame["lsda"], 5)
    assert head.hex() in ("ff9b21011c", "ff9b21011d")
    lsda = im.read(frame["lsda"], head[2]+4)
    assert lsda[5+head[4]:7+head[4]].hex() == "7f00" and lsda[-1] == 0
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
            if ("SerializeStruct$" if size == 285 else "SerializeStructVariantAsMapValue") in s.name
            and "content" in s.name and s["st_size"] == size]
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
    negatives = {}
    for va, size in ((0x45a7a30, 285), (0x467ded0, 277)):
        _, symbol, bad, rows = candidate(folder / "control", control, size)
        m = compare(bad, node.body(va), rows)
        assert not m["relocation_qualified"]
        negatives[hex(va)] = dict(symbol=symbol, length=size, sha256=digest(bad),
                                  prefix=bad[:36].hex(), differences=m["non_relocation_difference_offsets"])
    records, blob = [], bytearray()
    for va, (size, mode) in SPECS.items():
        im = Image(folder / mode / "tagged_arm_rmp")
        start, symbol, raw, rows = candidate(folder / mode, im, size)
        target = node.body(va)
        assert len(target) == len(raw) == len(im.body(start)) == size
        assert compare(im.body(start), target, rows)["relocation_qualified"]
        refs, linked = references(node, va, rows, va), references(im, start, rows, va)
        helpers = {}
        for ref, src, row in zip(refs, linked, rows, strict=True):
            if "length" not in ref or ref["name"] == "_rjem_malloc" or hex(ref.get("through_slot", ref["destination"])) in helpers:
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
            linked_body_sha256=digest(im.body(start)),
            callers=callers(node, va), bindings=refs, linked=linked,
            helpers=helpers))
        blob.extend(raw)
    return bytes(blob), dict(target_sha256=SHA, records=records, without_promotion=negatives)


def verify(node, blob, doc):
    assert doc["target_sha256"] == SHA and len(blob) == 864
    for key, load in (("0x45a7a30", "4c8b21"), ("0x467ded0", "4c8b3a")):
        bad = doc["without_promotion"][key]
        assert load in bad["prefix"] and bad["length"] == SPECS[int(key, 16)][0]
        assert bad["differences"] and max(bad["differences"]) < 36
        print(key, "without argpromotion", bad["prefix"], "differences", bad["differences"])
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
              "of", size-36, "outside RELA, CFI and", len(r["unwind"]["lsda"])//2, "LSDA bytes equal")
        print("Caller sites", [hex(c.get("site", c.get("start"))) for c in r["callers"]])
        for addr, h in r["helpers"].items():
            assert h["target_sha256"] == digest(node.body(int(addr, 16)))
            print(addr, "target", h["target_length"], "compiled", h["compiled_length"],
                  "differences", h.get("non_reloc_diffs", "extent mismatch"))
        box = 56 if size == 277 else 62
        assert target[box:box+3].hex() == "c60004"
        assert target[box+7:box+15].hex() == "48c740100b000000"
        growth = rows[2]["offset"]
        assert target[growth-12:growth-10].hex() == "750e"
        assert target[growth+12:growth+16].hex() == "48c1e104"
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
        windows.append(dict(id=WINDOW_PREFIX + "%x" % va, label="VoteGlobalAction buffered Unvalidated u64 field 0x" + format(va, "x"),
            target="node115", component="action-wire", dependency="vendored-crates", start=va, end=r["end"],
            target_body_sha256=r["target_body_sha256"], evidence=evidence,
            source=dict(path=source, encoding="binary", offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
            source_kind="vendored serde 1.0.229 rebuild, rustc 1.95.0 ThinLTO",
            boundary_basis="Complete node #115 .text FDE and equal symbol extent, CFI and LSDA equal. Vote and margin field sites in census. Placement and helper differences in census.",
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
