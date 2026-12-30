"""RE-005 #3912. CancelByCloid pretty JSON sequence. Static ELF only."""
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

WINDOW_PREFIX = "node115-aw-pretty-cancel-sequence-"
TARGETS = {0x4607a90: ("cancels", 0x46c9703)}
LENGTHS = {"cancels": 1688}


def layout(name):
    assert name == "cancels"
    words = {478: "asset", 626: "cloid", 1464: "internal error: entered unreachable code"}
    calls = {483: ("serialize_key", 0x4713ba0), 555: ("digits", 0x46ef430),
             631: ("serialize_key", 0x4713ba0), 737: ("encode", 0x3ee7590),
             1482: ("panic", 0x1680e60)}
    slots = {1482: 0x64df730}
    for k in (1645, 1671):
        calls[k] = ("panic_const_add_overflow", 0x1681da0)
        calls[k+13] = ("panic_const_sub_overflow", 0x1681e40)
        slots[k], slots[k+13] = 0x64df520, 0x64df848
    for k in (328, 863, 952, 988, 1025, 1061, 1097, 1133, 1172, 1214, 1405, 1509, 1545, 1584, 1623):
        calls[k] = ("do_reserve_and_handle", 0x43bd910)
    locations = {1471: 0x6493ad0, 1639: 0x6493878, 1652: 0x6493848, 1665: 0x6493860, 1678: 0x6493890}
    return words, calls, locations, slots, {116: [349, 599, 893, 1368]}


def caller(node, va):
    start = 0x36afdef - 95
    assert 0x36aef70 <= start < start+100 <= node.frames[0x36aef70]["end"]
    b = node.read(start, 100)
    base = 0x46c9640
    assert b[:4].hex() == "4883c708" and b[95] == 0xe8 and pc(b, start, 96) == base
    refs = {}
    for k, word in zip((7, 27, 48, 69), ("Action", "CancelByCloid", "type", "cancelByCloid")):
        assert b[k-3:k].hex() == "488d05"
        end = k + (17 if k == 7 else 18)
        assert int.from_bytes(b[end-4:end], "little") == len(word)
        dst = pc(b, start, k)
        assert node.read(dst, len(word)) == word.encode()
        refs[word] = hex(dst)
    body = node.body(base)
    assert len(body) == 780 and body[52] == 0xe8 and pc(body, base, 53) == 0x471ba50
    assert body[47:52].hex() == "b913000000"
    assert body[195] == 0xe8 and pc(body, base, 196) == va
    assert body[123:128].hex() == "ba07000000" and body[128] == 0xe8 and pc(body, base, 129) == 0x4713ba0
    assert body[189:195].hex() == "4889df4c89f6"
    for k, word in ((38, "CancelByCloidAction"), (116, "cancels")):
        dst = pc(body, base, k)
        assert node.read(dst, len(word)) == word.encode()
        refs[word] = hex(dst)
    return dict(site=hex(start+95), block=b.hex(), refs=refs, base=hex(base), call=hex(base+195),
                code=body[:200].hex(), sha256=digest(body))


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
                line += 23 if k == 1471 else 31
            assert path.endswith(b"/src/ser.rs") and image.read(dst+16, 8) == arms.struct.pack("<II", line, col)
            ref.update(path_length=length, path_digest=digest(path), line=line, column=col)
        elif k in copies:
            assert r["kind"] == 9 and r["symbol"] == "memcpy"
            assert not target or dst == 0x64df508
            table = image.elf.get_section_by_name(".rela.dyn")
            rel, = [rel for rel in table.iter_relocations() if rel["r_offset"] == dst]
            assert rel["r_info_type"] == 6 and rel["r_addend"] == 0
            assert image.elf.get_section(table["sh_link"]).get_symbol(rel["r_info_sym"]).name == "memcpy"
            assert body[k-3:k].hex() == "488b1d"
            for pos in copies[k]:
                assert body[pos:pos+2].hex() == "ffd3"
            ref.update(external="memcpy", kind="GLOB_DAT", indirect_call_offsets=copies[k])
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
    negative = Image(folder / "separate/tagged_arm_rmp")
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
        assert len(control) == sym["st_size"] == len(target)
        bad = compare(control, target, rows)["non_relocation_difference_offsets"]
        assert bad == [184, *range(1230, 1343), 1543, 1551, 1554, 1596], bad
        records.append(dict(start=va, end=va+len(raw), name=name, symbol=symbol, source_offset=len(blob),
                            target_body_sha256=digest(target), source_body_sha256=digest(raw),
                            caller=caller(node, va), linked_start=hex(start), target_fde=hex(node.frames[va]["fde"]),
                            unwind=node.unwind(va), compiled_unwind=im.unwind(start), bindings=refs, compiled_bindings=linked,
                            helpers=helpers, comparison=metrics, relocations=rows,
                            control=dict(shared_borrow=False, length=len(control), sha256=digest(control),
                                         differences=bad, empty=control[1230:1241].hex())))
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
        assert target[28:32].hex() == "488b4608" and target[37:41].hex() == "4c8b7610"
        assert target[73:77].hex() == "c604305b"
        assert target[84:89].hex() == "4d85f60f84" and pc(target, va, 89) == va+1230
        assert target[93:97].hex() == "4b8d04b6" and target[102:106].hex() == "488d0481"
        assert target[157:161].hex() == "4883c114"
        assert target[462:465].hex() == "8b6810"
        assert target[465:470] == target[613:618] == bytes.fromhex("ba05000000")
        assert target[713:723].hex() == "be22000000b910000000"
        assert target[1230:1234].hex() == "48895f18" and target[1247:1251].hex() == "c604305d"
        control = r["control"]
        assert not control["shared_borrow"] and control["length"] == len(target)
        assert control["differences"] == [184, *range(1230, 1343), 1543, 1551, 1554, 1596]
        assert control["empty"] == "4c8b3748895f18498b7610"
        print("Separate borrow control", control["length"], control["empty"], len(control["differences"]))


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    source, evidence = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, r in enumerate(records):
        va = r["start"]
        windows.append(dict(id=WINDOW_PREFIX + "%x" % va, label="CancelByCloid cancels, pretty JSON collect_seq",
            target="node115", component="action-wire", dependency="vendored-crates", start=va, end=r["end"],
            target_body_sha256=r["target_body_sha256"], evidence=evidence,
            source=dict(path=source, encoding="binary", offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
            source_kind="vendored serde_json 1.0.154 rebuild, rustc 1.95.0 ThinLTO",
            boundary_basis="Complete node #115 .text FDE and equal symbol extent, CIE and CFI equal, no LSDA. Empty array and 20-byte record traversal. Placement and helper differences in census.",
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
