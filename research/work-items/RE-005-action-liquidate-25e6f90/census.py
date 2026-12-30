"""RE-005 #3912. Owned MessagePack Liquidate, static ELF comparison only."""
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


def candidate(folder, name):
    image = Image(folder / "liquidate_rmp")
    sym, = [s for s in image.elf.get_section_by_name(".symtab").iter_symbols()
            if name in s.name and "6encode" in s.name and s["st_size"]]
    section = ".text." + sym.name
    obj, = [arms.ELFFile(arms.BytesIO(o.read_bytes())) for o in folder.glob("liquidate_rmp.liquidate_rmp.*.rcgu.o")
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
            assert data == LITERALS[DEST[r["r_offset"]]].encode()
        rows.append(dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                         addend=r["r_addend"], symbol=label))
    return image, sym["st_value"], sym.name, raw, rows


WINDOW_PREFIX = "node115-aw-rmp-liquidate-"
VA = 0x25e6f90
SIZE = 1434
HELPERS = {0x25e8bf0: "str9write_str", 0x25e9f10: "uint10write_uint",
           0x226e3e0: "Output7newtype", 0x21f6730: "Output5field",
           0x231e050: "do_reserve_and_handle"}
LITERALS = {0x5ed201: "Address", 0x5f165a: "defaultLiquidator", 0x5f14ae: "asset",
            0x5f1609: "liquidator_to_assets"}
DEST = {96: 0x25e8bf0, 110: 0x25e8bf0, 201: 0x5ed201, 219: 0x226e3e0, 296: 0x5f165a,
        320: 0x5ed201, 338: 0x226e3e0, 586: 0x5f14ae, 599: 0x25e8bf0, 616: 0x25e9f10,
        824: 0x5f1609, 847: 0x21f6730,
        **{k: 0x231e050 for k in (918, 957, 996, 1035, 1074, 1110, 1143, 1176,
                                    1209, 1245, 1282, 1315, 1348, 1384, 1421)}}


def caller(image, callee, target):
    name, tag, site = "LiquidateAction", "liquidate", 0x2bcd7d6
    if target:
        assert 0x2bcbbf0 <= site-101 < site+5 <= image.frames[0x2bcbbf0]["end"]
        assert image.read(site-101, 4) == bytes.fromhex("4883c608")
        base = site-97
    else:
        wrapper, = [s for s in image.elf.get_section_by_name(".symtab").iter_symbols()
                    if name+"4wrap" in s.name and s["st_size"]]
        base = wrapper["st_value"]+8
        site = base+94
        assert site+5 <= image.frames[base-8]["end"]
    raw = image.read(base, site+5-base)
    assert raw[-5] == 0xe8 and pc(raw, base, len(raw)-4) == callee
    assert raw[84:94].hex() == "4889542448488d542408"
    if target:
        assert raw[94:97].hex() == "4889df"
    literals = {}
    for i, word in enumerate(("Action", "Liquidate", "type", tag)):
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
            assert r["kind"] == 2 and ".rodata" in r["symbol"]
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


def rebuild(node, folder):
    name = "LiquidateAction"
    im, start, sym, raw, rows = candidate(folder/"writer", name)
    target = node.body(VA)
    assert len(raw) == len(target) == SIZE
    assert compare(im.body(start), target, rows)["relocation_qualified"]
    assert node.unwind(VA) == im.unwind(start)
    linked = bindings(im, start, rows, False)
    refs = bindings(node, VA, rows, True)
    alt, base, _, control, other = candidate(folder/"control", name)
    assert [(r["offset"], r["kind"]) for r in other] == [(r["offset"], r["kind"]) for r in rows]
    bindings(alt, base, other, False)
    assert len(control) == SIZE
    r = dict(name=name, start=VA, end=VA+SIZE, symbol=sym, source_offset=0,
             source_body_sha256=digest(raw), target_body_sha256=digest(target),
             target_fde=hex(node.frames[VA]["fde"]), unwind=node.unwind(VA),
             caller=caller(node, VA, True), compiled_caller=caller(im, start, False),
             bindings=refs, compiled_bindings=linked, relocations=rows,
             comparison=compare(raw, target, rows), control_sha256=digest(control),
             control_differences=compare(control, target, other)["non_relocation_difference_offsets"])
    return raw, dict(target_sha256=SHA, records=[r])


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
            assert src["helper"] == HELPERS[dst] and src["length"] != ref["length"]
            pair = (src["target"], src["sha256"], src["length"], ref["length"])
            assert helpers.setdefault(dst, pair) == pair
        assert raw[off:off+4] == bytes(4)
        struct.pack_into("<i", placed, off, dst-VA-off-4)
        mask.update({off+i: off for i in range(4)})
    assert placed == target and set(helpers) == set(HELPERS)
    result = compare(raw, target, rows)
    assert result == r["comparison"] and result["relocation_qualified"]
    assert r["control_differences"] == [475, 478, 487, 491, 502, 505, 514, 525, 526, 1215, 1251]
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
    print("22 calls and 5 literal operands checked. Placement and CFI equal.")
    print("Direct fixmap control differences", r["control_differences"])
    for dst, (_, _, a, b) in helpers.items():
        print(hex(dst), HELPERS[dst], "local", a, "node", b)
    print("All single-bit controls (one per byte) and extent mutations passed.")


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    source, evidence = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, r in enumerate(records):
        va = r["start"]
        windows.append(dict(id=WINDOW_PREFIX + "%x" % va,
            label=f"Tagged MessagePack {r['name']} owned buffer ({hex(va)})",
            target="node115", component="action-wire", start=va, end=r["end"],
            target_body_sha256=r["target_body_sha256"], evidence=evidence,
            source=dict(path=source, encoding="binary", offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
            source_kind="first-party clean-room rebuild, rustc 1.95.0 ThinLTO",
            boundary_basis="Complete node #115 .text FDE and equal symbol extent, CIE and CFI equal, no LSDA. Action dispatch literals, 22 direct calls and five literal operands checked. Local helper differences in census.",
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
