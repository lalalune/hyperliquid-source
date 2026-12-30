"""RE-005 #3912. Owned MessagePack Action amounts, static ELF comparison only."""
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
    image = Image(folder / "margin_rmp")
    sym, = [s for s in image.elf.get_section_by_name(".symtab").iter_symbols()
            if name in s.name and "6encode" in s.name and s["st_size"]]
    section = ".text." + sym.name
    obj, = [arms.ELFFile(arms.BytesIO(o.read_bytes())) for o in folder.glob("margin_rmp.margin_rmp.*.rcgu.o")
            if (section + "\0").encode() in o.read_bytes()]
    raw = obj.get_section_by_name(section).data()
    assert len(raw) == sym["st_size"] == len(image.body(sym["st_value"]))
    tab = obj.get_section_by_name(".rela" + section)
    symbols = obj.get_section(tab["sh_link"])
    rows = []
    for r in tab.iter_relocations():
        ref = symbols.get_symbol(r["r_info_sym"])
        label = ref.name or obj.get_section(ref["st_shndx"]).name
        rows.append(dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                         addend=r["r_addend"], symbol=label))
    return image, sym["st_value"], sym.name, raw, rows


WINDOW_PREFIX = "node115-aw-owned-rmp-amount-"
TARGETS = {
    0x25e3080: ("UpdateUserLeverage", "updateLeverage", 0x2bcdb6e, 789),
    0x25e4cd0: ("UpdateIsolatedMargin", "updateIsolatedMargin", 0x2bcc252, 780),
}
HELPERS = {0x25e8bf0: "str9write_str", 0x25e9f10: "uint10write_uint",
           0x25e8e80: "sint10write_sint", 0x25eab50: "Marker5to_u8",
           0x231e050: "do_reserve_and_handle"}


def calls(va):
    margin = int(va == 0x25e4cd0)
    return {96: 0x25e8bf0, 110: 0x25e8bf0, 212: 0x25e9f10, 341-3*margin: 0x25eab50,
            446-9*margin: 0x25e8e80 if margin else 0x25e9f10,
            **{k-9*margin: 0x231e050 for k in (527, 563, 596, 632, 668, 704, 740, 776)}}


def caller(image, va, callee, target):
    name, tag, site, _ = TARGETS[va]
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
    for i, word in enumerate(("Action", name, "type", tag)):
        k = 21*i
        assert raw[k:k+3].hex() == "488d05"
        dest = pc(raw, base, k+3)
        assert image.read(dest, len(word)) == word.encode()
        assert int.from_bytes(raw[k+17:k+21], "little") == len(word)
        literals[word] = hex(dest)
    return dict(site=hex(site), block_hex=raw.hex(), literals=literals)


def bindings(image, va, start, rows, target):
    expected = calls(va)
    raw = image.body(start)
    assert [r["offset"] for r in rows] == list(expected)
    result = []
    for r in rows:
        k = r["offset"]
        assert (r["kind"], r["width"], r["addend"]) == (4, 4, -4)
        assert raw[k-1] == 0xe8 and HELPERS[expected[k]] in r["symbol"]
        dst = pc(raw, start, k)
        if target:
            assert dst == expected[k]
        else:
            symbols = image.elf.get_section_by_name(".symtab")
            sym, = [s for s in symbols.iter_symbols() if s.name == r["symbol"].removeprefix(".text.unlikely.").removeprefix(".text.")]
            assert sym["st_value"] == dst and sym["st_size"] == len(image.body(dst))
        result.append(dict(offset=k, target=hex(dst), length=len(image.body(dst)),
                           helper=HELPERS[expected[k]], sha256=digest(image.body(dst))))
    return result


def rebuild(node, folder):
    blob, records = bytearray(), []
    for va, (name, tag, site, size) in TARGETS.items():
        im, start, sym, raw, rows = candidate(folder/"writer", name)
        target = node.body(va)
        assert len(raw) == len(target) == size
        assert compare(im.body(start), target, rows)["relocation_qualified"]
        assert node.unwind(va) == im.unwind(start)
        refs = bindings(node, va, va, rows, True)
        linked = bindings(im, va, start, rows, False)
        helpers = {}
        for ref, src, row in zip(refs, linked, rows, strict=True):
            dst = ref["target"]
            if dst in helpers:
                assert dict(helpers[dst]["linked"], offset=src["offset"]) == src
                continue
            info = dict(ref, compiled_length=src["length"])
            row = dict(row, symbol=row["symbol"].removeprefix(".text.unlikely."))
            h, = arms.helper_checks(folder, "writer", node, [info], [row]).values()
            h["linked"] = src
            if "relocations" in h:
                addr, orig = int(src["target"], 16), int(dst, 16)
                assert compare(im.body(addr), node.body(orig), h["relocations"])["relocation_qualified"]
                assert im.unwind(addr) == node.unwind(orig)
                h["unwind"] = im.unwind(addr)
            helpers[dst] = h
        _, _, _, ordinary, other = candidate(folder/"ordinary", name)
        assert [r["offset"] for r in other] == list(calls(va))
        control = compare(ordinary, target, other)
        records.append(dict(name=name, start=va, end=va+size, symbol=sym, source_offset=len(blob),
                            source_body_sha256=digest(raw), target_body_sha256=digest(target),
                            target_fde=hex(node.frames[va]["fde"]), unwind=node.unwind(va),
                            caller=caller(node, va, va, True), compiled_caller=caller(im, va, start, False),
                            bindings=refs, compiled_bindings=linked, helpers=helpers, relocations=rows,
                            comparison=compare(raw, target, rows), ordinary_sha256=digest(ordinary),
                            ordinary_differences=control["non_relocation_difference_offsets"]))
        blob.extend(raw)
    return bytes(blob), dict(target_sha256=SHA, records=records)


def verify(node, blob, doc):
    assert doc["target_sha256"] == SHA
    assert [r["start"] for r in doc["records"]] == list(TARGETS)
    pos = 0
    shared = {}
    for r in doc["records"]:
        va = r["start"]
        name, tag, site, size = TARGETS[va]
        target = node.body(va)
        raw = blob[pos:pos+size]
        assert pos == r["source_offset"] and len(raw) == len(target) == size
        pos += size
        assert r["name"] == name and r["end"] == va+size
        assert r["source_body_sha256"] == digest(raw) and r["target_body_sha256"] == digest(target)
        assert node.unwind(va) == r["unwind"] and r["target_fde"] == hex(node.frames[va]["fde"])
        assert caller(node, va, va, True) == r["caller"]
        assert set(r["caller"]["literals"]) == set(r["compiled_caller"]["literals"])
        rows = r["relocations"]
        assert bindings(node, va, va, rows, True) == r["bindings"]
        assert set(r["helpers"]) == {hex(a) for a in calls(va).values()}
        for addr, h in r["helpers"].items():
            dst = int(addr, 16)
            assert h["target_sha256"] == digest(node.body(dst)) and h["target_length"] == len(node.body(dst))
            assert h["target"] == addr and h["linked"]["length"] == h["compiled_length"]
            if dst == 0x25eab50:
                assert h["non_reloc_diffs"] == [] and h["unwind"] == node.unwind(dst)
            else:
                assert h["compiled_length"] != h["target_length"]
            prior = shared.setdefault(dst, h)
            assert dict(prior, linked=dict(prior["linked"], offset=h["linked"]["offset"])) == h
        placed = bytearray(raw)
        mask = {}
        for (off, dst), src in zip(calls(va).items(), r["compiled_bindings"], strict=True):
            assert src["offset"] == off and src["helper"] == HELPERS[dst]
            assert src["target"] == shared[dst]["linked"]["target"]
            assert raw[off:off+4] == bytes(4)
            struct.pack_into("<i", placed, off, dst-va-off-4)
            mask.update({off+i: off for i in range(4)})
        assert placed == target
        result = compare(raw, target, rows)
        assert result == r["comparison"] and result["relocation_qualified"]
        assert r["ordinary_differences"] == [81, 82, 118, 119]
        for i in range(size):
            damaged = bytearray(target)
            damaged[i] ^= 1
            assert compare(raw, damaged, rows)["relocation_qualified"] == (i in mask)
            if i in mask:
                k = mask[i]
                assert pc(damaged, va, k) != calls(va)[k]
        try:
            compare(raw[:-1], target, rows)
        except ValueError:
            pass
        else:
            raise AssertionError("short candidate accepted")
        print(hex(va), name, r["target_fde"], result["raw_equal_bytes"], "/", size, "raw,",
              result["equal_non_relocation_bytes"], "/", size-len(mask), "fixed,",
              len(rows), "PLT32. Placement and CFI equal. Ordinary differences", r["ordinary_differences"])
    assert pos == len(blob) and set(shared) == set(HELPERS)
    for dst, h in shared.items():
        print(hex(dst), HELPERS[dst], "local", h["compiled_length"], "node", h["target_length"])
    # Independent prior placed evidence for the four differing local extents.
    for dst, packet, off in [(0x25e8bf0, "rmp-encode", 7548), (0x25e9f10, "rmp-encode", 12404),
                             (0x25e8e80, "rmp-encode", 8198), (0x231e050, "sort-reverse", 2354)]:
        previous = HERE.parent / f"RE-002-node115-{packet}-link" / "linked-code.bin"
        b = node.body(dst)
        assert previous.read_bytes()[off:off+len(b)] == b
    print("Four prior placed bodies equal. All single-bit controls (one per byte) and truncations passed.")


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
            boundary_basis="Complete node #115 .text FDE and equal symbol extent, CIE and CFI equal, no LSDA. Action dispatch literals and 13 direct calls checked. Local helper differences in census.",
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
