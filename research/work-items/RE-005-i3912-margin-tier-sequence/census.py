"""RE-005 #3912. Replay the buffered margin tier sequence."""
import argparse
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PREV = ROOT / "research/work-items/RE-005-i3912-vote-buffered-words"
spec = importlib.util.spec_from_file_location("words", PREV / "census.py")
words = importlib.util.module_from_spec(spec)
spec.loader.exec_module(words)
Image, SHA, digest, pc, compare = words.Image, words.SHA, words.digest, words.pc, words.compare
VA = 0x459f900
WINDOW_PREFIX = "node115-aw-margin-tier-sequence-"
REFS = {
    68: (9, "handle_error", 0x64df498),
    113: (9, "_rjem_malloc", 0x64df480),
    191: (9, "_rjem_malloc", 0x64df480),
    334: (2, "RawMarginTier", 0x7db2d5),
    368: (2, "lowerBound", 0x7db2e2),
    373: (4, "SerializeStruct$GT$15serialize_field", 0x45a7a30),
    450: (2, "MaxLeverage", 0x7d2409),
    532: (2, "Unvalidated", 0x7db279),
    649: (2, "maxLeverage", 0x7db2ec),
    692: (9, "grow_one", 0x64e5f98),
    843: (9, "grow_one", 0x64e5f90),
    989: (9, "_rjem_malloc", 0x64df480),
    **{k: (9, "handle_alloc_error", 0x64df490) for k in (1092, 1110, 1128)},
    **{k: (9, "handle_error", 0x64df498) for k in (1146, 1162)},
    **{k: (4, "drop_in_place", 0x46ecd10) for k in (1178, 1197, 1226, 1247, 1268)},
    1278: (4, "drop_in_place", 0x46ef1c0),
    1286: (4, "drop_in_place", 0x46eed80),
    1294: (4, "_Unwind_Resume", 0x63f0a50),
    **{k: (9, "panic_in_cleanup", 0x64df4c0) for k in (1186, 1205, 1234, 1255, 1300, 1306, 1312)},
}


def callers(node):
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

    literal(0x36b1469, "488d05", b"perpDeploy")
    call(0x36b1486, 0x36a8550)
    span(0x36aef70, 0x36b1469, 0x36b148b)
    literal(0x36a88d2, "4c8d0d", b"insertMarginTable")
    assert node.read(0x36a88e3, 10).hex() == "41b8040000006a026a11"
    span(0x36a8550, 0x36a88d2, 0x36a88f2)
    literal(0x36a895a, "488d35", b"marginTable")
    call(0x36a896e, 0x467dcf0)
    span(0x36a8550, 0x36a8956, 0x36a8973)
    call(0x467dd0d, 0x469cca0)
    span(0x467dcf0, 0x467dcf0, 0x467dd12)
    literal(0x469cced, "4c8d25", b"RawMarginTable")
    literal(0x469ce42, "488d35", b"UnvalidatedCollection")
    assert node.read(0x469ce3e, 4).hex() == "4983c718"
    assert node.read(0x469ce4c, 8).hex() == "ba150000004c89f9"
    call(0x469ce54, VA)
    span(0x469cca0, 0x469cced, 0x469cd08)
    span(0x469cca0, 0x469ce3e, 0x469ce59)
    return result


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
    assert head.hex() == "ff9b6d0169"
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
    assert (left["personality_size"], right["personality_size"]) == (1439, 1439)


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
                if k == 191:
                    assert body[k-3:k].hex() == "488b1d"
                    assert all(body[j:j+2].hex() == "ffd3" for j in (297, 396, 478))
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


def candidate(folder, im, size):
    sym, = [s for s in words.symbols(im, "serialize_newtype_struct")
            if "ContentSerializer" in s.name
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
    im = Image(folder / "json/tagged_arm_rmp")
    start, symbol, raw, rows = candidate(folder / "json", im, 1316)
    assert len(im.body(start)) == len(raw) == len(node.body(VA)) == 1316
    assert compare(im.body(start), node.body(VA), rows)["relocation_qualified"]
    refs = references(node, VA, rows, VA)
    linked = references(im, start, rows, VA)
    # Verify the linked lowerBound field receives its word by value, as in #115.
    field = next(x for x in linked if x["offset"] == 373)
    field_prefix = im.body(field["destination"])[:30]
    assert field_prefix[21:30].hex() == "c604240448894c2408"
    helpers = {}
    for ref, src, row in zip(refs, linked, rows, strict=True):
        if "length" not in ref or ref["name"] == "_rjem_malloc" or hex(ref.get("through_slot", ref["destination"])) in helpers:
            continue
        a = ref.get("through_slot", ref["destination"])
        b = src.get("through_slot", src["destination"])
        info = dict(target=hex(a), helper=ref["name"], compiled_length=src["length"])
        h, = words.arms.helper_checks(folder, "json", node, [info], [row]).values()
        if h["target_length"] == h["compiled_length"]:
            assert compare(im.body(b), node.body(a), h["relocations"])["non_relocation_difference_offsets"] == h["non_reloc_diffs"]
        helpers[hex(a)] = h


    a = unwind(node, VA)["personality"]
    b = unwind(im, start)["personality"]
    info = dict(target=hex(a), helper="personality", compiled_length=len(im.body(b)))
    h, = words.arms.helper_checks(folder, "json", node, [info], [dict(symbol="rust_eh_personality")]).values()
    assert compare(im.body(b), node.body(a), h["relocations"])["non_relocation_difference_offsets"] == h["non_reloc_diffs"]
    helpers[hex(a)] = h

    control = Image(folder / "late/tagged_arm_rmp")
    _, _, other, negative_rows = candidate(folder / "late", control, 1316)
    negative = dict(sha256=digest(other), body=other.hex(), relocations=negative_rows,
                    comparison=compare(other, node.body(VA), negative_rows))
    r = dict(start=VA, end=VA+1316, symbol=symbol, source_offset=0,
             target_body_sha256=digest(node.body(VA)), source_body_sha256=digest(raw),
             linked_body_sha256=digest(im.body(start)), comparison=compare(raw, node.body(VA), rows),
             relocations=rows, bindings=refs, linked=linked, helpers=helpers,
             unwind=unwind(node, VA), compiled_unwind=unwind(im, start),
             callers=callers(node), lower_bound_prefix=field_prefix.hex())
    return raw, dict(target_sha256=SHA, records=[r], late=negative)


def verify(node, raw, doc):
    assert doc["target_sha256"] == SHA and len(raw) == 1316
    r, = doc["records"]
    va, size, target, rows = VA, 1316, node.body(VA), r["relocations"]
    control = doc["late"]
    assert not control["comparison"]["relocation_qualified"] and control["sha256"] != digest(raw)
    other = bytes.fromhex(control["body"])
    assert digest(other) == control["sha256"]
    assert compare(other, target, control["relocations"]) == control["comparison"]
    print("Late iterator differences", len(control["comparison"]["non_relocation_difference_offsets"]))
    assert (r["start"], r["end"], r["source_offset"]) == (va, va+size, 0)

    assert "ContentSerializer" in r["symbol"] and "serialize_newtype_struct" in r["symbol"]
    assert target[23:27].hex() == "4c8b7910" and target[80:84].hex() == "4c8b7108"
    assert target[30:34].hex() == "48c1e606" and target[37:41].hex() == "48c1e83a"
    assert target[103:105].hex() == "741a" and target[131:136].hex() == "b808000000"
    assert target[165:169].hex() == "49c1e704"
    assert target[352:355].hex() == "498b0e" and target[377:382].hex() == "410fb64608"
    assert target[898:901].hex() == "c60315" and target[1028:1031].hex() == "c60313"
    assert r["target_body_sha256"] == digest(target) and r["source_body_sha256"] == digest(raw)
    assert references(node, va, rows, va) == r["bindings"] and callers(node) == r["callers"]
    assert unwind(node, va) == r["unwind"]
    check_unwind(r["unwind"], r["compiled_unwind"])
    m = compare(raw, target, rows)
    assert m == r["comparison"] and m["relocation_qualified"]
    print(hex(va), m["raw_equal_bytes"], "of", size, "raw,", m["equal_non_relocation_bytes"],
          "of", size-128, "outside RELA, CFI and", len(r["unwind"]["lsda"])//2, "LSDA bytes equal")
    print("Caller chain checked through 0x467dcf0 and 0x469cca0")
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
        windows.append(dict(id=WINDOW_PREFIX + "%x" % va, label="Buffered RawMarginTier sequence 0x" + format(va, "x"),
            target="node115", component="action-wire", dependency="vendored-crates", start=va, end=r["end"],
            target_body_sha256=r["target_body_sha256"], evidence=evidence,
            source=dict(path=source, encoding="binary", offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
            source_kind="vendored serde 1.0.229 rebuild, rustc 1.95.0 ThinLTO",
            boundary_basis="Complete node #115 .text FDE and equal symbol extent, CFI and LSDA equal. RawMarginTable and marginTable sites in census. Placement and helper differences in census.",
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
            census.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
        assert (blob, doc) == (bodies.read_bytes(), json.loads(census.read_text()))
    verify(node, bodies.read_bytes(), json.loads(census.read_text()))
