"""RE-005 #3912. Borrowed MessagePack Liquidate, static ELF comparison only."""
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


def candidate(folder, name, control=False):
    image = Image(folder / "borrowed")
    sym, = [s for s in image.elf.get_section_by_name(".symtab").iter_symbols()
            if name in s.name and "9serialize" in s.name and s["st_size"]]
    section = ".text." + sym.name
    obj, = [arms.ELFFile(arms.BytesIO(o.read_bytes())) for o in folder.glob("borrowed.borrowed.*.rcgu.o")
            if (section + "\0").encode() in o.read_bytes()]
    raw = obj.get_section_by_name(section).data()
    assert len(raw) == sym["st_size"] == len(image.body(sym["st_value"]))
    tab = obj.get_section_by_name(".rela" + section)
    symbols = obj.get_section(tab["sh_link"])
    rows = []
    for r in tab.iter_relocations():
        ref = symbols.get_symbol(r["r_info_sym"])
        label = ref.name or obj.get_section(ref["st_shndx"]).name
        if r["r_info_type"] == 2:
            data = obj.get_section(ref["st_shndx"]).data()
            off = r["r_offset"]
            literal = LITERALS[DEST[off + 3 if control and off > 770 else off]].encode()
            start = ref["st_value"]
            assert ref["st_size"] in (0, len(literal)) and data[start:start+len(literal)] == literal
        rows.append(dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                         addend=r["r_addend"], symbol=label))
    return image, sym["st_value"], sym.name, raw, rows


WINDOW_PREFIX = "node115-aw-borrowed-liquidate-"
VA = 0x25e5fe0
SIZE = 997
HELPERS = {0x25e8750: "str9write_str", 0x2277b70: "serialize_newtype_struct",
           0x2278880: "serialize_struct_variant", 0x21f4ef0: "serialize_field",
           0x21f3f50: "serialize_field", 0x231dc90: "finish_grow",
           0x231e050: "do_reserve_and_handle"}
LITERALS = {0x459fa4: "user", 0x5ed201: "Address", 0x5f165a: "defaultLiquidator",
            0x5f166b: "request", 0x455060: "LiquidateRequest", 0x459480: "Isolated",
            0x5f14ae: "asset", 0x5f16a4: "Cross", 0x5f1609: "liquidator_to_assets"}
DEST = {153: 0x25e8750, 177: 0x25e8750, 201: 0x459fa4, 214: 0x25e8750,
        235: 0x5ed201, 251: 0x2277b70, 275: 0x5f165a, 288: 0x25e8750,
        309: 0x5ed201, 325: 0x2277b70, 349: 0x5f166b, 362: 0x25e8750,
        392: 0x455060, 399: 0x459480, 425: 0x2278880, 463: 0x5f14ae,
        484: 0x21f4ef0, 588: 0x231dc90, 663: 0x231e050, 729: 0x231dc90,
        791: 0x455060, 798: 0x5f16a4, 821: 0x2278880, 851: 0x5f1609,
        872: 0x21f3f50, 963: 0x231e050}


def caller(image, callee, target):
    if target:
        site = 0x2bd0156
        assert 0x2bce570 <= site-101 < site+5 <= image.frames[0x2bce570]["end"]
        assert image.read(site-101, 4) == bytes.fromhex("4883c608")
        base = site-97
    else:
        wrapper, = [s for s in image.elf.get_section_by_name(".symtab").iter_symbols()
                    if "borrowed5named" in s.name and s["st_size"]]
        start = wrapper["st_value"]
        assert image.read(start+64, 4) == bytes.fromhex("4883c608")
        base = start + 222
        site = base + 104
        assert site+5 <= image.frames[start]["end"]
    raw = image.read(base, site+5-base)
    assert raw[-5] == 0xe8 and pc(raw, base, len(raw)-4) == callee
    literals = {}
    for i, word in enumerate(("Action", "Liquidate", "type", "liquidate")):
        k = 21*i
        assert raw[k:k+3].hex() == "488d05"
        dest = pc(raw, base, k+3)
        assert image.read(dest, len(word)) == word.encode()
        assert int.from_bytes(raw[k+17:k+21], "little") == len(word)
        literals[word] = hex(dest)
    return dict(site=hex(site), block_hex=raw.hex(), literals=literals)


def bindings(image, start, rows, target):
    raw = image.body(start)
    assert [r["offset"] for r in rows] == list(DEST)
    result = []
    for r in rows:
        k = r["offset"]
        va = DEST[k]
        dst = pc(raw, start, k)
        assert (r["width"], r["addend"]) == (4, -4)
        if target:
            assert dst == va
        if va in LITERALS:
            label = LITERALS[va]
            assert r["kind"] == 2 and "anon" in r["symbol"]
            assert image.read(dst, len(label)) == label.encode()
            result.append(dict(offset=k, target=hex(dst), literal=label))
        else:
            assert r["kind"] == 4 and raw[k-1] == 0xe8 and HELPERS[va] in r["symbol"]
            if not target:
                name = r["symbol"].removeprefix(".text.unlikely.").removeprefix(".text.")
                sym, = [s for s in image.elf.get_section_by_name(".symtab").iter_symbols()
                        if s.name == name]
                assert sym["st_value"] == dst and sym["st_size"] == len(image.body(dst))
            result.append(dict(offset=k, target=hex(dst), helper=HELPERS[va],
                               length=len(image.body(dst)), sha256=digest(image.body(dst))))
    return result


# Existing windows only. Follow the Cross field through reserve and growth.
EDGES = {
    0x2277b70: {98: 0x64e4d08, 109: 0x25e8750, 187: 0x64e4d08, 201: 0x5f3c3c},
    0x21f4ef0: {47: 0x25e8750, 69: 0x25e9c70},
    0x21f3f50: {47: 0x25e8750, 335: 0x2229530, 395: 0x231dc90, 480: 0x231e050},
    0x231e050: {19: 0x64df498, 96: 0x231dc90, 138: 0x64df498},
    0x231dc90: {111: 0x64df580, 125: 0x64df588, 168: 0x64df590, 179: 0x64df480},
}


def helpers(node, im, folder, rows, linked):
    addresses = {DEST[r["offset"]]: int(r["target"], 16) for r in linked if "helper" in r}
    symbols = {DEST[r["offset"]]: r["symbol"] for r in rows}
    result = []
    for va, destinations in EDGES.items():
        start = addresses[va]
        section = (".text." if va in (0x21f3f50, 0x21f4ef0, 0x2277b70) else ".text.unlikely.") + symbols[va]
        obj, = [arms.ELFFile(arms.BytesIO(o.read_bytes())) for o in folder.glob("*.rcgu.o")
                if (section + "\0").encode() in o.read_bytes()]
        body = obj.get_section_by_name(section).data()
        tab = obj.get_section_by_name(".rela" + section)
        syms = obj.get_section(tab["sh_link"])
        relocs = []
        for r in tab.iter_relocations():
            name = syms.get_symbol(r["r_info_sym"]).name
            k = r["r_offset"]
            dst = pc(im.body(start), start, k)
            target = destinations[k]
            kind = r["r_info_type"]
            assert r["r_addend"] == -4 and kind == (9 if target >= 0x6400000 else 2 if target == 0x5f3c3c else 4)
            if target in addresses:
                assert dst == addresses[target] and name == symbols[target]
            elif kind == 4:
                assert {0x2229530: "collect_seq", 0x25e9c70: "write_uint"}[target] in name
            elif kind == 2:
                assert node.read(target, 14) == im.read(dst, 14) == b"expected tuple"
            else:
                assert target in node.relative and dst in im.relative
                if target == 0x64e4d08:
                    assert node.relative[target] == 0x2eabb50 and "to_hex_raw" in name
                    assert any(s.name == name and s["st_value"] == im.relative[dst]
                               for s in im.elf.get_section_by_name(".symtab").iter_symbols())
            relocs.append(dict(offset=k, kind=kind, addend=-4, symbol=name,
                                compiled_operand=hex(dst), target_operand=hex(target),
                                compiled_callee=hex(im.relative.get(dst, dst)),
                                target_callee=hex(node.relative.get(target, target))))
        assert compare(im.body(start), node.body(va), relocs)["relocation_qualified"]
        assert node.unwind(va) == im.unwind(start)
        result.append(dict(start=va, body_hex=body.hex(), relocations=relocs,
                           comparison=compare(body, node.body(va), relocs), unwind=node.unwind(va)))
    return result


def check_helpers(node, records):
    assert [r["start"] for r in records] == list(EDGES)
    for r in records:
        va, raw, rows = r["start"], bytes.fromhex(r["body_hex"]), r["relocations"]
        target = node.body(va)
        assert node.unwind(va) == r["unwind"]
        assert [x["offset"] for x in rows] == list(EDGES[va])
        for x in rows:
            offset = x["offset"]
            dst = pc(target, va, offset)
            assert dst == EDGES[va][offset] == int(x["target_operand"], 16)
            assert hex(node.relative.get(dst, dst)) == x["target_callee"]
        result = compare(raw, target, rows)
        assert r["comparison"] == result and result["relocation_qualified"]
        print("Prior window", hex(va), result["raw_equal_bytes"], "/", len(raw),
              "raw,", result["equal_non_relocation_bytes"], "fixed, CFI equal")


def rebuild(node, folder):
    name = "LiquidateAction"
    im, start, sym, raw, rows = candidate(folder/"writer", name)
    target = node.body(VA)
    assert len(raw) == len(target) == SIZE
    assert compare(im.body(start), target, rows)["relocation_qualified"]
    assert node.unwind(VA) == im.unwind(start)
    linked = bindings(im, start, rows, False)
    refs = bindings(node, VA, rows, True)
    _, _, _, control, other = candidate(folder/"control", name, True)
    assert len(control) == SIZE-3
    assert [row["offset"] for row in other] == [off - (3 if off > 770 else 0) for off in DEST]
    assert raw[770:773] == bytes.fromhex("4889d8")
    r = dict(name=name, start=VA, end=VA+SIZE, symbol=sym, source_offset=0,
             source_body_sha256=digest(raw), target_body_sha256=digest(target),
             target_fde=hex(node.frames[VA]["fde"]), unwind=node.unwind(VA),
             caller=caller(node, VA, True), compiled_caller=caller(im, start, False),
             bindings=refs, compiled_bindings=linked, relocations=rows,
             comparison=compare(raw, target, rows), control_sha256=digest(control),
             control_length=len(control))
    return raw, dict(target_sha256=SHA, records=[r],
                     helper_checks=helpers(node, im, folder/"writer", rows, linked))


def verify(node, raw, doc):
    assert doc["target_sha256"] == SHA
    r, = doc["records"]
    assert r["start"] == VA and r["end"] == VA+SIZE and not r["source_offset"]
    target = node.body(VA)
    assert len(raw) == len(target) == SIZE
    assert digest(raw) == r["source_body_sha256"] and digest(target) == r["target_body_sha256"]
    assert node.unwind(VA) == r["unwind"] and r["target_fde"] == hex(node.frames[VA]["fde"])
    assert caller(node, VA, True) == r["caller"]
    assert set(r["caller"]["literals"]) == set(r["compiled_caller"]["literals"])
    rows = r["relocations"]
    assert bindings(node, VA, rows, True) == r["bindings"]
    placed = bytearray(raw)
    mask, helpers = {}, {}
    for (off, dst), src, ref in zip(DEST.items(), r["compiled_bindings"], r["bindings"], strict=True):
        assert src["offset"] == off
        if dst in LITERALS:
            assert src["literal"] == LITERALS[dst]
        else:
            assert src["helper"] == HELPERS[dst] and src["length"] > 0
            pair = (src["target"], src["sha256"], src["length"], ref["length"])
            assert helpers.setdefault(dst, pair) == pair
        assert raw[off:off+4] == bytes(4)
        struct.pack_into("<i", placed, off, dst-VA-off-4)
        mask.update({off+i: off for i in range(4)})
    assert placed == target and set(helpers) == set(HELPERS)
    result = compare(raw, target, rows)
    assert result == r["comparison"] and result["relocation_qualified"]
    assert r["control_length"] == 994 and len({v[0] for v in helpers.values()}) == 7
    for i in range(SIZE):
        damaged = bytearray(target)
        damaged[i] ^= 1
        assert compare(raw, damaged, rows)["relocation_qualified"] == (i in mask)
        if i in mask:
            k = mask[i]
            assert pc(damaged, VA, k) != DEST[k]
    for damaged in [raw[:-1], raw+b"\x00"]:
        try:
            compare(damaged, target, rows)
        except ValueError:
            pass
        else:
            raise AssertionError("invalid length accepted")
    print(hex(VA), r["target_fde"], result["raw_equal_bytes"], "/", SIZE, "raw,",
          result["equal_non_relocation_bytes"], "/", SIZE-len(mask), "fixed.")
    print("15 calls and 11 literal operands checked. Placement and CFI equal.")
    print("No pointer escape, unmatched extent", r["control_length"])
    for dst, (_, _, a, b) in helpers.items():
        print(hex(dst), HELPERS[dst], "local", a, "node", b)
    check_helpers(node, doc["helper_checks"])
    print("All single-bit controls (one per byte) and extent mutations passed.")


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    source, evidence = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, r in enumerate(records):
        va = r["start"]
        windows.append(dict(id=WINDOW_PREFIX + "%x" % va,
            label=f"Tagged MessagePack {r['name']} borrowed buffer ({hex(va)})",
            target="node115", component="action-wire", start=va, end=r["end"],
            target_body_sha256=r["target_body_sha256"], evidence=evidence,
            source=dict(path=source, encoding="binary", offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
            source_kind="first-party clean-room rebuild, rustc 1.95.0 ThinLTO",
            boundary_basis="Complete node #115 .text FDE and equal symbol extent, CIE and CFI equal, no LSDA. Action dispatch literals, 15 direct calls and eleven literal operands checked. Local helper differences in census.",
            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={source: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--builds", type=Path, nargs=2)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit("assertions required")
    node = Image(ROOT / "artifacts/node/115/hl-node", SHA)
    bodies, census = HERE / "bodies.bin", HERE / "census.json"
    print("RE-005 #3912", SHA)
    if args.builds:
        a, b = args.builds
        assert a.resolve() != b.resolve()
        blob, doc = rebuild(node, a)
        assert (blob, doc) == rebuild(node, b)
        if args.write:
            bodies.write_bytes(blob)
            census.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
        assert (blob, doc) == (bodies.read_bytes(), json.loads(census.read_text(encoding="utf-8")))
    verify(node, bodies.read_bytes(), json.loads(census.read_text(encoding="utf-8")))
