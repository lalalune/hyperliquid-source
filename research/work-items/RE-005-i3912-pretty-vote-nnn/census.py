"""RE-005 #3912. VoteGlobal nnn pretty JSON. Static ELF only."""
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

WINDOW_PREFIX = "node115-aw-pretty-vote-nnn-"
TARGETS = {0x471f170: ("nnn", 0x46bda83)}
LENGTHS = {"nnn": 822}


def layout(name):
    assert name == "nnn"
    panic = "internal error: entered unreachable code"
    words = {268: name, 611: panic, 738: panic}
    calls = {112: ("serialize_key", 0x4713ba0), 224: ("format_escaped_str_contents", 0x46708b0),
             286: ("serialize_entry", 0x4653d90), 629: ("panic", 0x1680e60), 756: ("panic", 0x1680e60),
             805: ("panic_const_add_overflow", 0x1681da0), 818: ("panic_const_sub_overflow", 0x1681e40)}
    for k in (477, 559, 592, 653, 687, 721, 783):
        calls[k] = ("do_reserve_and_handle", 0x43bd910)
    locations = {618: 0x6493ad0, 745: 0x6493ae8, 799: 0x6493878, 812: 0x6493848}
    slots = {629: 0x64df730, 756: 0x64df730, 805: 0x64df520, 818: 0x64df848}
    return words, calls, locations, slots, {411: 440}


def caller(node, va):
    start = 0x36b0549 - 91
    assert 0x36aef70 <= start < start+96 <= node.frames[0x36aef70]["end"]
    b = node.read(start, 96)
    assert b[91] == 0xe8 and pc(b, start, 92) == 0x46bd4e0
    refs = {}
    for k, word in zip((3, 23, 44, 65), ("Action", "VoteGlobal", "type", "VoteGlobalAction")):
        assert b[k-3:k].hex() == "488d05"
        end = k + (17 if k == 3 else 18)
        assert int.from_bytes(b[end-4:end], "little") == len(word)
        dst = pc(b, start, k)
        assert node.read(dst, len(word)) == word.encode()
        refs[word] = hex(dst)
    site = TARGETS[va][1]
    end = 0x46beb02
    assert 0x46bd4e0 <= site-10 < site+10 < end+10 <= node.frames[0x46bd4e0]["end"]
    code = node.read(site-10, 20)
    assert code[:11].hex() == "4883c3084889f74889dee8" and pc(code, site-10, 11) == va
    assert code[15] == 0xe9 and pc(code, site-10, 16) == end
    result = node.read(end, 10)
    assert result.hex() == "31c04883c4785b415ec3"
    return dict(action=hex(start+91), block=b.hex(), refs=refs, site=hex(site), code=code.hex(),
                result=hex(end), epilogue=result.hex())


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
            line, col = {0x6493ad0: (664, 42), 0x6493ae8: (678, 42), 0x6493878: (2022, 9), 0x6493848: (2032, 9)}[locations[k]]
            if not target:
                line += 27 if k in (618, 745) else 15
            assert path.endswith(b"/src/ser.rs") and image.read(dst+16, 8) == arms.struct.pack("<II", line, col)
            ref.update(path_length=length, path_digest=digest(path), line=line, column=col)
        elif k in copies:
            assert r["kind"] == 9 and r["symbol"] == "memcpy"
            assert not target or dst == 0x64df508
            table = image.elf.get_section_by_name(".rela.dyn")
            rel, = [rel for rel in table.iter_relocations() if rel["r_offset"] == dst]
            assert rel["r_info_type"] == 6 and rel["r_addend"] == 0
            assert image.elf.get_section(table["sh_link"]).get_symbol(rel["r_info_sym"]).name == "memcpy"
            call = copies[k]
            assert body[k-3:k].hex() == "488b2d" and body[call:call+2].hex() == "ffd5"
            ref.update(external="memcpy", kind="GLOB_DAT", indirect_call_offset=call)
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
            if "vote_nnn" in s.name and s["st_size"]]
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
    negative = Image(folder / "propagate/tagged_arm_rmp")
    for va, (name, _) in TARGETS.items():
        im, start, symbol, raw, rows = candidate(folder / "ordinary", name)
        target = node.body(va)
        assert len(raw) == len(target) == LENGTHS[name]
        metrics = compare(raw, target, rows)
        assert metrics["relocation_qualified"] and compare(im.body(start), target, rows)["relocation_qualified"]
        assert im.unwind(start) == node.unwind(va)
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
            if "got_target" in ref:
                h = dict(target=hex(dst), target_sha256=ref["sha256"], target_length=ref["length"],
                         compiled_length=src["length"], source="external to driver object")
            else:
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
                if "vote_nnn" in s.name and s["st_size"]]
        control = negative.body(sym["st_value"])
        assert len(control) == sym["st_size"] == len(target)+2
        assert control[512:518].hex() == "31c04883c418"
        records.append(dict(start=va, end=va+len(raw), name=name, symbol=symbol, source_offset=len(blob),
                            target_body_sha256=digest(target), source_body_sha256=digest(raw),
                            caller=caller(node, va), linked_start=hex(start), target_fde=hex(node.frames[va]["fde"]),
                            unwind=node.unwind(va), bindings=refs, compiled_bindings=linked,
                            helpers=helpers, comparison=metrics, relocations=rows,
                            control=dict(propagate=True, length=len(control), sha256=digest(control),
                                         instructions=control[512:518].hex())))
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
            if dst in (0x4713ba0, 0x4653d90, 0x43bd910):
                assert (h["compiled_length"], h["target_length"]) == {
                    0x4713ba0: (515, 520), 0x4653d90: (344, 354), 0x43bd910: (127, 142)}[dst]
            elif dst == 0x46708b0:
                assert not h["non_reloc_diffs"] and not h["linked_diffs"]
            else:
                assert h["source"] == "external to driver object"
                assert h["compiled_length"] == h["target_length"]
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
              "outside relocations, CFI equal. One bit flipped per byte. Truncation rejected.")
        assert target[14:18].hex() == "4c8b7f40" and target[22:28].hex() == "4883f8ff0f84"
        assert pc(target, va, 28) == va+796
        assert target[265:268].hex() == "488d35" and target[277:285].hex() == "ba030000004889d9"
        assert target[394:399].hex() == "4d85ff0f84" and pc(target, va, 399) == va+527
        assert target[512:516].hex() == "4883c418" and target[527:531].hex() == "4c897310"
        assert r["control"]["propagate"] and r["control"]["length"] == len(target)+2
        assert r["control"]["instructions"] == "31c04883c418"
        base = 0x4653d90
        helper = node.body(base)
        assert helper[17] == 0xe8 and pc(helper, base, 18) == 0x4713ba0
        assert helper[36:43].hex() == "488b7b084c8b33"
        assert helper[89:95].hex() == "4983fe01753f" and 95+helper[94] == 158
        assert helper[98] == 0xe8 and pc(helper, base, 99) == 0x46ef580
        assert pc(helper, base, 145) == 0x64df508
        assert helper[182:189] == bytes.fromhex("c70430") + b"null"
        print("0x4653d90", helper[36:43].hex(), helper[89:103].hex(), helper[182:189].hex())
        print("Result control", r["control"])


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    source, evidence = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, r in enumerate(records):
        va = r["start"]
        windows.append(dict(id=WINDOW_PREFIX + "%x" % va, label="VoteGlobal nnn pretty JSON, specialized TaggedSerializer::serialize_newtype_variant",
            target="node115", component="action-wire", dependency="vendored-crates", start=va, end=r["end"],
            target_body_sha256=r["target_body_sha256"], evidence=evidence,
            source=dict(path=source, encoding="binary", offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
            source_kind="vendored serde 1.0.229 specialization, rustc 1.95.0 without LTO",
            boundary_basis="Complete node #115 .text FDE and equal symbol extent, CIE and CFI equal, no LSDA. VoteGlobalAction nnn, caller clears eax. Placement and helper differences in census.",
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
