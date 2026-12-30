"""#115 pretty JSON tuple field GasAuctionChange at 0x4675050."""
import argparse
import importlib.util
import json
import re
import struct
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
buffered = packet("vote-buffered-words")
Image, SHA, digest, compare, pc = tier.Image, tier.SHA, tier.digest, tier.compare, tier.pc
words = tier.words
WINDOW_PREFIX = "node115-aw-pretty-gas-change-"
GAS = 0x4675050
REFS = {
    36: (2, "D", 0x7da2a7), 63: (2, "GasAuctionChange", 0x451900),
    129: (9, "grow_one", 0x64e5f90), 257: (2, "GasAuctionChangeParams", 0x7db576),
    285: (4, "Option", 0x466fd10), 352: (2, "d", 0x7da15d),
    485: (4, "Option", 0x4670310), 552: (2, "s", 0x7d9f8c),
    675: (4, "Option", 0x466fd10), 846: (2, "i", 0x7da0d4),
    966: (2, "m", 0x7da15e), 979: (4, "serialize_field", 0x45a7a30),
    1097: (2, "E", 0x7da2a8), 1126: (9, "handle_alloc_error", 0x64df490),
    1144: (9, "handle_error", 0x64df498), 1236: (4, "drop_in_place", 0x46ef1c0),
    **{k: (9, "_rjem_malloc", 0x64df480) for k in (219, 1062)},
    **{k: (9, "grow_one", 0x64e5f98) for k in (391, 591, 885)},
    **{k: (4, "drop_in_place", 0x3d90d10) for k in (734, 1277)},
    **{k: (4, "drop_in_place", 0x46ecd10) for k in (1155, 1174, 1193, 1217, 1342)},
    **{k: (9, "_rjem_sdallocx", 0x64df4a0) for k in (769, 1312)},
    **{k: (4, "_Unwind_Resume", 0x63f0a50) for k in (1320, 1350)},
    **{k: (9, "panic_in_cleanup", 0x64df4c0) for k in (1163, 1182, 1201, 1225, 1244, 1326, 1356)},
}


def callers(node):
    sec = node.elf.get_section_by_name(".text")
    code = sec.data()
    sites = [sec["sh_addr"]+k for m in re.finditer(rb"[\xe8\xe9]", code)
             if (k := m.start()) + 5 <= len(code)
             and sec["sh_addr"]+k+5+struct.unpack_from("<i", code, k+1)[0] == GAS]
    assert sites == [0x46be53e], sites
    return dict(sites=sites, blocks=buffered.callers(node, 0x45a7a30))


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
    assert head.hex() == "ff9b790174"
    base, count, offset, header = 3, 116, 121, 5
    lsda = im.read(frame["lsda"], base + offset + 1)
    assert lsda[header+count:header+count+2].hex() == "7f00" and lsda[-1] == 0
    return dict(cie=cie.hex(), fde=fde.hex(), lsda=lsda.hex(), frame=frame,
                personality_slot=slot, personality=personality,
                personality_size=len(im.body(personality)), personality_sha256=digest(im.body(personality)))


def references(im, va, rows, target):
    refs = REFS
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


def candidate(folder, im):
    sym, = [s for s in words.symbols(im, "GasAuctionChange")
            if "SerializeTupleVariantAsMapValue" in s.name
            and "PrettyFormatter" in s.name and s["st_size"] > 1000]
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
    va, mode = GAS, "gas"
    im = Image(folder / mode / "tagged_arm_rmp")
    start, symbol, raw, rows = candidate(folder / mode, im)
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
        if a == 0x45a7a30:
            assert "SerializeStruct" in row["symbol"] and "Unvalidated" in row["symbol"]
        if hex(a) not in helpers:
            measure(a, b, left["name"], row)
    measure(uw["personality"], built["personality"], "personality", dict(symbol="rust_eh_personality"))
    path = folder / "control"
    control = Image(path / "tagged_arm_rmp")
    addr, _, other, rels = candidate(path, control)
    assert len(other) == len(control.body(addr)) != len(raw)
    records.append(dict(start=va, end=va+len(raw), symbol=symbol, source_offset=len(data),
                        target_body_sha256=digest(target), source_body_sha256=digest(raw),
                        linked_body_sha256=digest(im.body(start)), comparison=compare(raw, target, rows),
                        relocations=rows, bindings=refs, linked=linked, helpers=helpers,
                        unwind=uw, compiled_unwind=built,
                        ordinary_box=dict(body=other.hex(), sha256=digest(other), relocations=rels)))
    data += raw
    return data, dict(target_sha256=SHA, records=records, callers=callers(node))


def verify(node, blob, doc):
    assert doc["target_sha256"] == SHA and len(blob) == 1360
    assert doc["callers"] == callers(node)
    print("VoteGlobalAction F caller and m field cross-checked")
    assert node.read(0x466fd17, 3).hex() == "4885f6"
    assert node.read(0x4670317, 4).hex() == "4883fe01"
    for va, code in [(0x4675064, "4c8b3e4983ff02"), (0x4675163, "498b7610"),
                     (0x4675228, "498b5608"), (0x46752e9, "498b7618"),
                     (0x467540f, "498b4e20"), (0x467547f, "c6001a")]:
        assert node.read(va, len(code)//2).hex() == code
    r, = doc["records"]
    va, size, offset, rejected = GAS, 1360, 0, 1393
    raw = blob[offset:offset+size]
    target, rows = node.body(va), r["relocations"]
    assert (r["start"], r["end"], r["source_offset"]) == (va, va+size, offset)
    assert "SerializeTupleVariantAsMapValue" in r["symbol"] and "PrettyFormatter" in r["symbol"]
    assert "GasAuctionChange" in r["symbol"]
    control = r["ordinary_box"]
    other = bytes.fromhex(control["body"])
    assert len(other) == rejected and digest(other) == control["sha256"]
    print(hex(va), "ordinary Box rejected", rejected, "vs", size)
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
    mask = {k+i: k for k in REFS for i in range(4)}
    for i in range(size):
        bad = bytearray(raw)
        bad[i] ^= 1
        assert compare(bad, target, rows)["relocation_qualified"] == (i in mask)
        if i in mask:
            k = mask[i]
            corrupted = bytearray(target)
            corrupted[i] ^= 1
            assert pc(corrupted, va, k) != REFS[k][2]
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
        windows.append(dict(id=WINDOW_PREFIX + "%x" % va, label="Pretty GasAuctionChange tuple field 0x" + format(va, "x"),
            target="node115", component="action-wire", start=va, end=r["end"],
            target_body_sha256=r["target_body_sha256"], evidence=evidence,
            source=dict(path=source, encoding="binary", offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
            source_kind="Independent Rust driver and serde 1.0.229, rustc 1.95.0 ThinLTO",
            boundary_basis="Complete node #115 .text FDE and equal symbol extent, CFI and LSDA equal. VoteGlobalAction F and m sites in census. Placement and helper differences in census.",
            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
        windows[-1]["dependency"] = "vendored-crates"
    return dict(windows=windows, evidence_sha256={source: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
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
