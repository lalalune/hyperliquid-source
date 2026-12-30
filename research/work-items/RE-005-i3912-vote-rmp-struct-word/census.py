"""RE-005 #3912. Replay the shared MessagePack Content struct field."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PREV = HERE.with_name("RE-005-i3912-vote-buffered-words")
spec = importlib.util.spec_from_file_location("words", PREV / "census.py")
words = importlib.util.module_from_spec(spec)
spec.loader.exec_module(words)
Image, SHA, digest, pc, compare = words.Image, words.SHA, words.digest, words.pc, words.compare
VA = 0x45a7400
WINDOW_PREFIX = "node115-aw-vote-rmp-struct-word-"
OFFSETS = [53, 98, 140, 250, 263, 271, 282, 290, 296]
# Local instance of the prior packet's operand checker. Same slots as JSON.
words.REFS[VA] = dict(zip(OFFSETS, words.OPERANDS, strict=True))


def callers(node):
    text = node.elf.get_section_by_name(".text")
    base, code = text["sh_addr"], text.data()
    sites, i = [], -1
    while (i := code.find(b"\xe8", i+1, len(code)-4)) != -1:
        if base+i+5+struct.unpack_from("<i", code, i+1)[0] == VA:
            sites.append(base+i)
    assert sites == [0x45a273d, 0x46b9137]
    result = []
    def span(start, lo, hi):
        assert start <= lo < hi <= node.frames[start]["end"]
        result.append(dict(frame=node.frames[start], site=lo, code=node.read(lo, hi-lo).hex()))

    def call(addr, dst):
        data = node.read(addr, 5)
        assert data[0] == 232 and pc(data, addr, 1) == dst

    def literal(addr, op, value):
        data = node.read(addr, 7)
        assert data[:3].hex() == op and node.read(pc(data, addr, 3), len(value)) == value

    literal(0x469c86d, "4c8d25", b"RawMarginTable")
    literal(0x469c9e8, "488d35", b"UnvalidatedCollection")
    call(0x469c9fa, 0x45a25c0)
    span(0x469c820, 0x469c86d, 0x469c89f)
    span(0x469c820, 0x469c9e4, 0x469c9ff)
    literal(0x45a270b, "488d05", b"RawMarginTier")
    assert node.read(0x45a2720, 9).hex() == "4c8b4500b90a000000"
    literal(0x45a2736, "488d15", b"lowerBound")
    call(sites[0], VA)
    span(0x45a25c0, 0x45a270b, 0x45a2753)
    for frame, tag, variant in [(0x46bae40, 0x46bc3ff, 0x471cd40), (0x46c3d40, 0x46c52ff, 0x471c8e0)]:
        literal(tag, "488d15", b"F")
        call(tag+18, variant)
        call(tag+164, 0x4674750)
        span(frame, tag, tag+169)
    call(0x467476a, 0x46b8da0)
    span(0x4674750, 0x4674750, 0x467476f)
    literal(0x46b8e20, "488d05", b"GasAuctionChangeParams")
    span(0x46b8da0, 0x46b8e20, 0x46b8e46)
    assert node.read(0x46b911d, 4).hex() == "4d8b4620"
    literal(0x46b9121, "488d15", b"m")
    assert node.read(0x46b9132, 5).hex() == "b901000000"
    call(sites[1], VA)
    span(0x46b8da0, 0x46b911d, 0x46b9147)
    return result


def candidate(folder, im, size):
    sym, = [s for s in words.symbols(im, "serialize_field")
            if "SerializeStruct$" in s.name
            and "content" in s.name and s["st_size"] == size]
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
    im = Image(folder / "rmp/tagged_arm_rmp")
    start, symbol, raw, rows = candidate(folder / "rmp", im, 300)
    assert len(im.body(start)) == len(raw) == len(node.body(VA)) == 300
    assert compare(im.body(start), node.body(VA), rows)["relocation_qualified"]
    refs = words.references(node, VA, rows, VA)
    linked = words.references(im, start, rows, VA)
    helpers = {}
    for ref, src, row in zip(refs, linked, rows, strict=True):
        if "length" not in ref or ref["name"] == "_rjem_malloc" or hex(ref.get("through_slot", ref["destination"])) in helpers:
            continue
        a = ref.get("through_slot", ref["destination"])
        b = src.get("through_slot", src["destination"])
        info = dict(target=hex(a), helper=ref["name"], compiled_length=src["length"])
        h, = words.arms.helper_checks(folder, "rmp", node, [info], [row]).values()
        if h["target_length"] == h["compiled_length"]:
            assert compare(im.body(b), node.body(a), h["relocations"])["non_relocation_difference_offsets"] == h["non_reloc_diffs"]
        helpers[hex(a)] = h

    # The adjacent JSON profile uses the same keys but has no result pointer.
    json_image = Image(folder / "json/tagged_arm_rmp")
    _, _, other, _ = candidate(folder / "json", json_image, 285)
    control = dict(length=len(other), sha256=digest(other), prefix=other[:32].hex())
    r = dict(start=VA, end=VA+300, symbol=symbol, source_offset=0,
             target_body_sha256=digest(node.body(VA)), source_body_sha256=digest(raw),
             linked_body_sha256=digest(im.body(start)), comparison=compare(raw, node.body(VA), rows),
             relocations=rows, bindings=refs, linked=linked, helpers=helpers,
             unwind=words.unwind(node, VA), compiled_unwind=words.unwind(im, start),
             callers=callers(node))
    return raw, dict(target_sha256=SHA, records=[r], json_control=control)


def verify(node, raw, doc):
    assert doc["target_sha256"] == SHA and len(raw) == 300
    r, = doc["records"]
    va, size, target, rows = VA, 300, node.body(VA), r["relocations"]
    control = doc["json_control"]
    assert control["length"] == 285 and control["sha256"] != digest(raw)
    print("JSON control", control)
    assert (r["start"], r["end"], r["source_offset"]) == (va, va+size, 0)
    assert "SerializeStruct$" in r["symbol"] and "SerializeStructVariant" not in r["symbol"]
    assert target[211:224].hex() == "48b80400000000000080488903"
    assert r["target_body_sha256"] == digest(target) and r["source_body_sha256"] == digest(raw)
    assert words.references(node, va, rows, va) == r["bindings"] and callers(node) == r["callers"]
    assert words.unwind(node, va) == r["unwind"]
    words.check_unwind(r["unwind"], r["compiled_unwind"])
    m = compare(raw, target, rows)
    assert m == r["comparison"] and m["relocation_qualified"]
    print(hex(va), m["raw_equal_bytes"], "of", size, "raw,", m["equal_non_relocation_bytes"],
          "of", size-36, "outside RELA, CFI and", len(r["unwind"]["lsda"])//2, "LSDA bytes equal")
    print("Both direct E8 xrefs checked at 0x45a273d and 0x46b9137")
    for addr, h in r["helpers"].items():
        assert h["target_sha256"] == digest(node.body(int(addr, 16)))
        print(addr, "target", h["target_length"], "compiled", h["compiled_length"],
              "differences", h.get("non_reloc_diffs", "extent mismatch"))
    box = 66
    assert target[box:box+3].hex() == "c60004"
    assert target[box+7:box+15].hex() == "48c740100b000000"
    growth = rows[2]["offset"]
    assert target[growth-12:growth-10].hex() == "750e"
    assert target[growth+12:growth+16].hex() == "48c1e104"
    mask = {k+i: k for k in words.REFS[va] for i in range(4)}
    for i in range(size):
        bad = bytearray(raw)
        bad[i] ^= 1
        assert compare(bad, target, rows)["relocation_qualified"] == (i in mask)
        if i in mask:
            k = mask[i]
            corrupted = bytearray(target)
            corrupted[i] ^= 1
            assert pc(corrupted, va, k) != words.REFS[va][k][2]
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
        windows.append(dict(id=WINDOW_PREFIX + "%x" % va, label="MessagePack Content struct field lowerBound and m 0x" + format(va, "x"),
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
