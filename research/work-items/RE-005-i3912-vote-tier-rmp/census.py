"""#115 buffered RMP callers of SerializeStruct::serialize_field at 0x45a7400."""
import argparse
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def packet(name):
    path = HERE.with_name("RE-005-i3912-" + name) / "census.py"
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


tier = packet("margin-tier-sequence")
callers = packet("vote-rmp-struct-word").callers
Image, SHA, digest, compare, pc = tier.Image, tier.SHA, tier.digest, tier.compare, tier.pc
words = tier.words
WINDOW_PREFIX = "node115-aw-vote-tier-rmp-"
GAS, TIERS = 0x46b8da0, 0x45a25c0
# Offset in the symbol, object relocation type, symbol fragment or literal, target VA.
REFS = {
    GAS: {
        42: (2, "GasAuctionChange", 0x451900),
        61: (2, "D", 0x7da2a7),
        92: (9, "_rjem_malloc", 0x64df480),
        131: (2, "GasAuctionChangeParams", 0x7db576),
        162: (4, "Option", 0x466fd10),
        279: (2, "d", 0x7da15d),
        418: (4, "Option", 0x4670310),
        525: (2, "s", 0x7d9f8c),
        654: (4, "Option", 0x466fd10),
        777: (2, "i", 0x7da0d4),
        900: (2, "m", 0x7da15e),
        920: (4, "serialize_field", 0x45a7400),
        972: (9, "_rjem_malloc", 0x64df480),
        1028: (2, "GasAuctionChange", 0x451900),
        1047: (2, "E", 0x7da2a8),
        1204: (9, "handle_alloc_error", 0x64df490),
        1222: (9, "handle_error", 0x64df498),
        1292: (4, "drop_in_place", 0x46ef1c0),
        **{k: (9, "grow_one", 0x64e5f98) for k in (321, 567, 819)},
        **{k: (4, "drop_in_place", 0x3d90d10) for k in (1134, 1325)},
        **{k: (4, "drop_in_place", 0x46ecd10) for k in (1233, 1252, 1271, 1386)},
        **{k: (9, "_rjem_sdallocx", 0x64df4a0) for k in (1170, 1361)},
        **{k: (4, "_Unwind_Resume", 0x63f0a50) for k in (1369, 1394)},
        **{k: (9, "panic_in_cleanup", 0x64df4c0) for k in (1241, 1260, 1279, 1300, 1375, 1400)},
    },
    TIERS: {
        68: (9, "handle_error", 0x64df498),
        113: (9, "_rjem_malloc", 0x64df480),
        183: (9, "_rjem_malloc", 0x64df480),
        334: (2, "RawMarginTier", 0x7db2d5),
        377: (2, "lowerBound", 0x7db2e2),
        382: (4, "serialize_field", 0x45a7400),
        475: (2, "MaxLeverage", 0x7d2409),
        557: (2, "Unvalidated", 0x7db279),
        674: (2, "maxLeverage", 0x7db2ec),
        720: (9, "grow_one", 0x64e5f98),
        882: (9, "grow_one", 0x64e5f90),
        1029: (9, "_rjem_malloc", 0x64df480),
        1666: (4, "drop_in_place", 0x46ef1c0),
        1674: (4, "drop_in_place", 0x46eed80),
        **{k: (4, "drop_in_place", 0x3d90d10) for k in (1166, 1262, 1469, 1549)},
        **{k: (9, "_rjem_sdallocx", 0x64df4a0) for k in (1202, 1293, 1504, 1585)},
        **{k: (9, "handle_alloc_error", 0x64df490) for k in (1330, 1348, 1366)},
        **{k: (9, "handle_error", 0x64df498) for k in (1384, 1400)},
        **{k: (4, "drop_in_place", 0x46ecd10) for k in (1416, 1438, 1614, 1635, 1656)},
        **{k: (4, "_Unwind_Resume", 0x63f0a50) for k in (1512, 1682)},
        **{k: (9, "panic_in_cleanup", 0x64df4c0) for k in (1427, 1449, 1518, 1593, 1622, 1643, 1688, 1694, 1700)},
    }
}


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
    if head.hex() == "ff9b6d0169":
        base, count, offset = 3, 105, 109
        header = 5
    else:
        assert im.read(frame["lsda"], 7).hex() == "ff9b8c01018601"
        base, count, offset = 4, 134, 140
        header = 7
    lsda = im.read(frame["lsda"], base + offset + 1)
    assert lsda[header+count:header+count+2].hex() == "7f00" and lsda[-1] == 0
    return dict(cie=cie.hex(), fde=fde.hex(), lsda=lsda.hex(), frame=frame,
                personality_slot=slot, personality=personality,
                personality_size=len(im.body(personality)), personality_sha256=digest(im.body(personality)))


def references(im, va, rows, target):
    refs = REFS[target]
    body, out = im.body(va), []
    assert [r["offset"] for r in rows] == sorted(refs)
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
                if target == TIERS and k == 183:
                    assert body[k-3:k].hex() == "488b1d"
                    assert all(body[j:j+2].hex() == "ffd3" for j in (297, 421, 503))
                else:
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


def candidate(folder, im, mode):
    needle = "GasAuctionChange" if mode == "gas" else "serialize_newtype_struct"
    sym, = [s for s in words.symbols(im, needle)
            if "ContentSerializer" in s.name
            and "content" in s.name and s["st_size"] > 1000]
    section = ".text." + sym.name
    obj, = [words.arms.ELFFile(words.arms.BytesIO(p.read_bytes())) for p in folder.glob("*.rcgu.o")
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
    records, data = [], b""
    for va, mode in [(GAS, "gas"), (TIERS, "tiers")]:
        im = Image(folder / mode / "tagged_arm_rmp")
        start, symbol, raw, rows = candidate(folder / mode, im, mode)
        target = node.body(va)
        assert len(im.body(start)) == len(raw) == len(target)
        assert compare(im.body(start), target, rows)["relocation_qualified"]
        refs = references(node, va, rows, va)
        linked = references(im, start, rows, va)
        uw, built = unwind(node, va), unwind(im, start)
        tier.check_unwind(uw, built)
        helpers = {}

        def measure(a, b, name, row):
            info = dict(target=hex(a), helper=name, compiled_length=len(im.body(b)))
            h, = words.arms.helper_checks(folder, mode, node, [info], [row]).values()
            if len(node.body(a)) == len(im.body(b)):
                diff = compare(im.body(b), node.body(a), h["relocations"])
                assert diff["non_relocation_difference_offsets"] == h["non_reloc_diffs"]
            helpers[hex(a)] = h

        for left, right, row in zip(refs, linked, rows, strict=True):
            if "length" not in left or left["name"].startswith("_rjem_"):
                continue
            a = left.get("through_slot", left["destination"])
            b = right.get("through_slot", right["destination"])
            if a in (0x466fd10, 0x4670310):
                assert ("NonZero" in row["symbol"]) == (a == 0x466fd10)
                assert "Unvalidated" in row["symbol"]
            if a == 0x45a7400:
                assert "SerializeStruct" in row["symbol"] and "Unvalidated" in row["symbol"]
                assert bytes.fromhex("4c89442410") in im.body(b)[:40]
            if hex(a) not in helpers:
                measure(a, b, left["name"], row)
        measure(uw["personality"], built["personality"], "personality", dict(symbol="rust_eh_personality"))
        path = folder / (mode + "_default")
        control = Image(path / "tagged_arm_rmp")
        addr, _, other, rels = candidate(path, control, mode)
        assert len(other) == len(control.body(addr)) != len(raw)
        records.append(dict(start=va, end=va+len(raw), symbol=symbol, source_offset=len(data),
                            target_body_sha256=digest(target), source_body_sha256=digest(raw),
                            linked_body_sha256=digest(im.body(start)), comparison=compare(raw, target, rows),
                            relocations=rows, bindings=refs, linked=linked, helpers=helpers,
                            unwind=uw, compiled_unwind=built,
                            default_aliasing=dict(body=other.hex(), sha256=digest(other), relocations=rels)))
        data += raw
    return data, dict(target_sha256=SHA, records=records, callers=callers(node))


def verify(node, blob, doc):
    assert doc["target_sha256"] == SHA and len(blob) == 3108
    assert doc["callers"] == callers(node)
    print("VoteGlobalAction F and RawMarginTable callers, both direct sites of 0x45a7400 checked")
    assert node.read(0x466fd17, 3).hex() == "4885f6"
    assert node.read(0x4670317, 4).hex() == "4883fe01"
    assert node.read(GAS+20, 12).hex() == "4c8b3e4983ff027535c60312"
    assert node.read(0x46b8e35, 4).hex() == "498b7610"
    assert node.read(0x46b8f32, 4).hex() == "498b5608"
    assert node.read(0x46b9021, 4).hex() == "498b7618"
    assert node.read(0x46b9197, 10).hex() == "c60314c7430401000000"
    assert node.read(0x45a25e1, 4).hex() == "4c8b6910"
    assert node.read(0x45a2610, 4).hex() == "488b6908"
    assert node.read(0x45a2643, 5).hex() == "b808000000"
    assert node.read(0x45a26d7, 4).hex() == "4883c510"
    assert node.read(0x45a2753, 4).hex() == "0fb64508"
    assert node.read(0x45a2969, 4).hex() == "c6450015"
    assert node.read(0x45a29f1, 4).hex() == "c6450013"
    for r, (va, size, offset, rejected) in zip(doc["records"], [(GAS, 1404, 0, 1402),
                                                               (TIERS, 1704, 1404, 1703)], strict=True):
        raw = blob[offset:offset+size]
        target, rows = node.body(va), r["relocations"]
        assert (r["start"], r["end"], r["source_offset"]) == (va, va+size, offset)
        assert "ContentSerializer" in r["symbol"] and "rmp_serde" in r["symbol"]
        assert ("GasAuctionChange" if va == GAS else "serialize_newtype_struct") in r["symbol"]
        control = r["default_aliasing"]
        other = bytes.fromhex(control["body"])
        assert len(other) == rejected and digest(other) == control["sha256"]
        print(hex(va), "default aliasing rejected", rejected, "vs", size)
        assert r["target_body_sha256"] == digest(target) and r["source_body_sha256"] == digest(raw)
        assert references(node, va, rows, va) == r["bindings"]
        assert unwind(node, va) == r["unwind"]
        tier.check_unwind(r["unwind"], r["compiled_unwind"])
        m = compare(raw, target, rows)
        assert m == r["comparison"] and m["relocation_qualified"]
        print(hex(va), m["raw_equal_bytes"], "of", size, "raw,", m["equal_non_relocation_bytes"],
              "of", size-4*len(rows), "outside RELA, CFI and", len(r["unwind"]["lsda"])//2, "LSDA bytes equal")
        for addr, h in r["helpers"].items():
            assert h["target_sha256"] == digest(node.body(int(addr, 16)))
            print(addr, "target", h["target_length"], "compiled", h["compiled_length"],
                  "differences", h.get("non_reloc_diffs", "extent mismatch"))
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
        for cut in (raw[:-1], raw + b"\0", other):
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
        windows.append(dict(id=WINDOW_PREFIX + "%x" % va, label=("GasAuctionChange RMP 0x" if va == GAS else "RawMarginTier RMP sequence 0x") + format(va, "x"),
            target="node115", component="action-wire", start=va, end=r["end"],
            target_body_sha256=r["target_body_sha256"], evidence=evidence,
            source=dict(path=source, encoding="binary", offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
            source_kind="Independent Rust driver and serde 1.0.229, rustc 1.95.0 ThinLTO",
            boundary_basis="Complete node #115 .text FDE and equal symbol extent, CFI and LSDA equal. VoteGlobalAction and RawMarginTable sites in census. Placement and helper differences in census.",
            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
        if va == TIERS:
            windows[-1]["dependency"] = "vendored-crates"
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
            census.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
        assert (blob, doc) == (bodies.read_bytes(), json.loads(census.read_text()))
    verify(node, bodies.read_bytes(), json.loads(census.read_text()))
