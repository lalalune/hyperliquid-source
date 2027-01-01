"""RE-005 #3912. SetSubDeployers pretty JSON sequence. Static ELF only."""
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

WINDOW_PREFIX = "node115-aw-pretty-sub-deployers-"
TARGETS = {0x4623ab0: ("setSubDeployers", 0x44bb8c3)}
LENGTHS = {"setSubDeployers": 1904}


def layout(name):
    assert name == "setSubDeployers"
    words = {487: "variant", 596: "user", 743: "allowed", 1692: "internal error: entered unreachable code"}
    calls = {492: ("serialize_key", 0x4713ba0), 565: ("SubDeployerVariant", 0x3c0b800),
             601: ("serialize_key", 0x4713ba0), 707: ("encode", 0x3ee7590),
             748: ("serialize_key", 0x4713ba0), 1710: ("panic", 0x1680e60)}
    slots = {1710: 0x64df730}
    for k in (1861, 1887):
        calls[k] = ("panic_const_add_overflow", 0x1681da0)
        calls[k+13] = ("panic_const_sub_overflow", 0x1681e40)
        slots[k], slots[k+13] = 0x64df520, 0x64df848
    for k in (313, 1036, 1130, 1163, 1197, 1231, 1267, 1303, 1339, 1375, 1408, 1442, 1633, 1734, 1767, 1803, 1839):
        calls[k] = ("do_reserve_and_handle", 0x43bd910)
    locations = {1699: 0x6493ad0, 1855: 0x6493878, 1868: 0x6493848, 1881: 0x6493860, 1894: 0x6493890}
    return words, calls, locations, slots, (351, 1071, 1594)


def caller(node, va):
    base = 0x44bb100
    b = node.body(base)
    assert len(b) == 8087 and b[1892:1895].hex() == "488d35"
    key = pc(b, base, 1895)
    assert node.read(key, 15) == b"setSubDeployers" and b[1899:1904].hex() == "ba0f000000"
    assert b[1907] == 0xe8 and pc(b, base, 1908) == 0x46708b0
    assert b[1981:1988].hex() == "4889df4c89f6e8" and pc(b, base, 1988) == va
    assert base + 1987 == TARGETS[va][1]
    return dict(base=hex(base), site=hex(base+1987), key=hex(key), code=b[1892:1992].hex(), sha256=digest(b))


def variants(image, va):
    # Resolve the signed table from each linked image, including the non-linear arm order.
    code = image.body(va)
    node = va == 0x3c0b800
    k = 7 if node else 10
    assert code[1:4].hex() == "0fb607" and code[k-3:k].hex() == "488d0d"
    assert code[k+4:k+13].hex() == "486304814801c8ffe0"
    table = pc(code, va, k)
    raw = image.read(table, 20)
    offsets = [table + x - va for x in arms.struct.unpack("<5i", raw)]
    assert offsets == ([20, 206, 116, 161, 68] if node else [23, 194, 110, 152, 68])
    words = ["registerAndAssociateNamedOutcomeFromTemplate", "registerQuestionFromTemplate",
             "registerStandaloneOutcomeFromTemplate", "settleOutcome", "settleQuestion"]
    refs = []
    for block, word in zip(offsets, words, strict=True):
        j = block + (31 if node else 28)
        assert code[j:j+3].hex() == "488d35" and code[j+7:j+12] == b"\xba" + len(word).to_bytes(4, "little")
        dest = pc(code, va, j+3)
        assert image.read(dest, len(word)) == word.encode()
        refs.append(dict(block=block, name=word, dest=hex(dest)))
    return dict(table=hex(table), entries=raw.hex(), refs=refs)


def bindings(image, start, rows, name, target):
    body = image.body(start)
    words, calls, locations, slots, copies = layout(name)
    assert [r["offset"] for r in rows] == sorted([*words, *calls, *locations, *copies])
    refs = []
    for r in rows:
        k = r["offset"]
        assert r["width"] == 4 and r["addend"] == -4
        dst = pc(body, start, k)
        ref = dict(offset=k, target=hex(dst))
        if k in words:
            word = words[k]
            assert r["kind"] == 2 and image.read(dst, len(word)) == word.encode()
            ref.update(literal=word)
        elif k in locations:
            assert r["kind"] == 2 and (not target or dst == locations[k])
            length = int.from_bytes(image.read(dst+8, 8), "little")
            path = image.read(image.relative[dst], length)
            line, col = {0x6493ad0: (664, 42), 0x6493878: (2022, 9), 0x6493848: (2032, 9),
                         0x6493860: (1979, 9), 0x6493890: (1989, 9)}[locations[k]]
            if not target:
                line += 23 if k == 1699 else 31
            assert path.endswith(b"/src/ser.rs") and image.read(dst+16, 8) == arms.struct.pack("<II", line, col)
            ref.update(path_length=length, path_digest=digest(path), line=line, column=col)
        elif k in copies:
            assert r["kind"] == 9 and r["symbol"] == "memcpy"
            assert not target or dst == 0x64df508
            table = image.elf.get_section_by_name(".rela.dyn")
            rel, = [rel for rel in table.iter_relocations() if rel["r_offset"] == dst]
            assert rel["r_info_type"] == 6 and rel["r_addend"] == 0
            assert image.elf.get_section(table["sh_link"]).get_symbol(rel["r_info_sym"]).name == "memcpy"
            assert body[k-2:k].hex() == "ff15"
            ref.update(external="memcpy", kind="GLOB_DAT")
        else:
            helper, expected = calls[k]
            if k in slots:
                assert r["kind"] == 9 and body[k-2:k] == bytes.fromhex("ff15")
                assert not target or dst == slots[k]
                dst = image.relative[dst]
                ref.update(got_target=hex(dst))
            else:
                assert r["kind"] == 4 and body[k-1] == 0xe8
            assert helper in r["symbol"] and (not target or dst == expected)
            ref.update(helper=helper, length=len(image.body(dst)), sha256=digest(image.body(dst)),
                       fde=hex(image.frames[dst]["fde"]), lsda=image.frames[dst]["lsda"])
        if k == 565:
            ref["variants"] = variants(image, dst)
        refs.append(ref)
    return refs


def candidate(folder, name):
    image = Image(folder / "tagged_arm_rmp")
    sym, = [s for s in image.elf.get_section_by_name(".symtab").iter_symbols()
            if "collect_seq" in s.name and s["st_size"]]
    section = ".text." + sym.name
    obj, = [arms.ELFFile(arms.BytesIO(o.read_bytes())) for o in folder.glob("tagged_arm_rmp.tagged_arm_rmp.*.rcgu.o")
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


def rebuild(node, folder):
    blob, records = bytearray(), []
    negative = Image(folder / "swapped/tagged_arm_rmp")
    for va, (name, _) in TARGETS.items():
        im, start, symbol, raw, rows = candidate(folder / "ordinary", name)
        target = node.body(va)
        assert len(raw) == len(target) == LENGTHS[name]
        metrics = compare(raw, target, rows)
        assert metrics["relocation_qualified"] and compare(im.body(start), target, rows)["relocation_qualified"]
        assert node.unwind(va) == im.unwind(start)
        refs = bindings(node, va, rows, name, True)
        linked = bindings(im, start, rows, name, False)
        # Compare GOT destinations as functions, keeping slot VAs in the bindings.
        helpers = {}
        for ref, src, row in zip(refs, linked, rows, strict=True):
            if "helper" not in ref:
                continue
            dst = int(ref.get("got_target", ref["target"]), 16)
            addr = int(src.get("got_target", src["target"]), 16)
            if hex(dst) in helpers:
                assert helpers[hex(dst)]["linked_start"] == hex(addr)
                continue
            info = dict(ref, target=hex(dst), compiled_length=src["length"])
            row = dict(row, symbol=row["symbol"].removeprefix(".text.unlikely."))
            h, = arms.helper_checks(folder, "ordinary", node, [info], [row]).values()
            helpers[hex(dst)] = h
            h["linked_start"] = hex(addr)
            if "relocations" in h:
                h["linked_diffs"] = compare(im.body(addr), node.body(dst), h["relocations"])["non_relocation_difference_offsets"]
            if node.frames[dst]["lsda"] is None and im.frames[addr]["lsda"] is None:
                h["unwind"] = node.unwind(dst)
                h["compiled_unwind"] = im.unwind(addr)
        sym, = [s for s in negative.elf.get_section_by_name(".symtab").iter_symbols()
                if "collect_seq" in s.name and s["st_size"]]
        control = negative.body(sym["st_value"])
        assert len(control) == sym["st_size"] == 1948 != len(target)
        records.append(dict(start=va, end=va+len(raw), name=name, symbol=symbol, source_offset=len(blob),
                            target_body_sha256=digest(target), source_body_sha256=digest(raw),
                            caller=caller(node, va), linked_start=hex(start), target_fde=hex(node.frames[va]["fde"]),
                            unwind=node.unwind(va), compiled_unwind=im.unwind(start), bindings=refs, compiled_bindings=linked,
                            helpers=helpers, comparison=metrics, relocations=rows,
                            control=dict(swapped=True, length=len(control), sha256=digest(control))))
        blob.extend(raw)
    return bytes(blob), dict(target_sha256=SHA, records=records)


def verify(node, blob, doc):
    assert doc["target_sha256"] == SHA and len(blob) == sum(LENGTHS.values())
    assert [r["start"] for r in doc["records"]] == list(TARGETS)
    offset = 0
    for r in doc["records"]:
        va = r["start"]
        target, rows = node.body(va), r["relocations"]
        assert r["end"] == va + len(target) == va + LENGTHS[r["name"]] and r["source_offset"] == offset
        raw = blob[offset:offset+len(target)]
        offset += len(target)
        assert digest(raw) == r["source_body_sha256"] and digest(target) == r["target_body_sha256"]
        assert node.unwind(va) == r["unwind"] and r["target_fde"] == hex(node.frames[va]["fde"])
        assert caller(node, va) == r["caller"] and r["name"] == TARGETS[va][0]
        assert bindings(node, va, rows, r["name"], True) == r["bindings"]
        assert {int(h["target"], 16) for h in r["helpers"].values()} == {dst for _, dst in layout(r["name"])[1].values()}
        for h in r["helpers"].values():
            dst = int(h["target"], 16)
            assert h["target_sha256"] == digest(node.body(dst))
            assert h["target_length"] == len(node.body(dst))
            if h["compiled_length"] == h["target_length"]:
                assert h["linked_diffs"] == h["non_reloc_diffs"]
            if "unwind" in h:
                assert node.unwind(dst) == h["unwind"]
            print(hex(dst), "build and node sizes", h["compiled_length"], h["target_length"],
                  "unmasked differences", h.get("non_reloc_diffs", "uncompared"),
                  "CFI", "open" if "unwind" not in h else
                  ("equal" if h["unwind"] == h["compiled_unwind"] else "different"))
        m = compare(raw, target, rows)
        assert m == r["comparison"] and m["relocation_qualified"]
        mask = {x["offset"] + j for x in rows for j in range(4)}
        for j in range(len(raw)):
            damaged = bytearray(target)
            damaged[j] ^= 1
            assert compare(raw, damaged, rows)["relocation_qualified"] == (j in mask)
            if j in mask:
                k, = [x["offset"] for x in rows if x["offset"] <= j < x["offset"] + 4]
                assert pc(damaged, va, k) != pc(target, va, k)
        try:
            compare(raw[:-1], target, rows)
        except ValueError:
            pass
        else:
            raise AssertionError("short extent accepted")
        print(hex(va), r["name"], m["raw_equal_bytes"], "/", len(raw), "raw,",
              m["equal_non_relocation_bytes"], "/", len(raw)-len(mask),
              "outside relocations, CFI equal")
        assert r["unwind"] == r["compiled_unwind"]
        print("One bit flipped per byte. Truncation rejected.")
        assert target[31:39].hex() == "4c8b6e084c8b6610"
        assert target[71:75].hex() == "c604305b"
        assert target[82:87].hex() == "4d85e40f84" and pc(target, va, 87) == va+1456
        assert target[91:105].hex() == "4b8d04a4498d04844d01ec4901c4"
        assert target[164:168].hex() == "4983c516"
        for index, width in ((474, 7), (583, 4), (730, 7)):
            assert target[index:index+5] == b"\xba" + width.to_bytes(4, "little")
        assert target[537:541].hex() == "498d7d01" and target[646:650].hex() == "498d5502"
        assert target[688:698].hex() == "be2a000000b914000000"
        assert target[725:730].hex() == "410fb66d00" and target[812:818].hex() == "40f6c501743e"
        assert target[848:852] == b"true" and target[915:919]+target[911:912] == b"false"
        assert target[1456:1460].hex() == "49895f18" and target[1473:1477].hex() == "c604305d"
        assert r["control"]["swapped"] and r["control"]["length"] == 1948
        print("Swapped variant and allowed", r["control"])
        print("Variant tables", r["bindings"][4]["variants"], r["compiled_bindings"][4]["variants"])


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    source, evidence = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, r in enumerate(records):
        va = r["start"]
        windows.append(dict(id=WINDOW_PREFIX + "%x" % va, label="OutcomeDeployOperation setSubDeployers, pretty JSON collect_seq",
            target="node115", component="action-wire", dependency="vendored-crates", start=va, end=r["end"],
            target_body_sha256=r["target_body_sha256"], evidence=evidence,
            source=dict(path=source, encoding="binary", offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
            source_kind="vendored serde_json 1.0.154 rebuild, rustc 1.95.0 ThinLTO",
            boundary_basis="Complete node #115 .text FDE and equal symbol extent, CIE and CFI equal, no LSDA. Empty array and 22-byte record traversal. Placement and helper differences in census.",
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
