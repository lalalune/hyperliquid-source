"""RE-005 #3912. Pretty JSON Signature, static ELF comparison only."""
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

WINDOW_PREFIX = "node115-aw-pretty-signature-"
TARGETS = {0x46E1120: ("Signature", 990)}
LENGTHS = {"Signature": 990}


def layout(name):
    assert name == "Signature"
    words = {87: "r", 282: "s", 482: "v", 798: "internal error: entered unreachable code"}
    calls = {100: ("serialize_key", 0x4713ba0), 261: ("encode", 0x3ee77f0),
             295: ("serialize_key", 0x4713ba0), 457: ("encode", 0x3ee77f0),
             498: ("write_byte", 0x4662540), 816: ("panic", 0x1680e60),
             973: ("panic_const_add_overflow", 0x1681da0),
             986: ("panic_const_sub_overflow", 0x1681e40)}
    for pos in (701, 785, 846, 882, 915, 951):
        calls[pos] = ("do_reserve_and_handle", 0x43bd910)
    locations = {805: 0x6493ad0, 967: 0x6493878, 980: 0x6493848}
    slots = {816: 0x64df730, 973: 0x64df520, 986: 0x64df848}
    return words, calls, locations, slots, {624: 664}


def callers(node, va):
    sites = {0x44b6060: 0x44b61d8, 0x44c4ff0: 0x44c5168, 0x44c69b0: 0x44c6be7,
             0x44cca40: 0x44ccb60, 0x45f6290: 0x45f63ff, 0x4606ce0: 0x46070dd,
             0x4609110: 0x46094fd, 0x461dfb0: 0x461e39d, 0x4653400: 0x4653445}
    named = {0x44b6060: ("VoteL1HashAction", 293, "signature", "4883c328"),
             0x44c4ff0: ("VoteAbciDigestAction", 293, "signature", "4883c328"),
             0x44c69b0: ("RegisterValidatorAction", 487, "coldUserSignature", "488d7b60"),
             0x44cca40: ("SignValidatorSetUpdateAction", 205, "signature", "4883c320")}
    out = []
    for start, site in sites.items():
        code = node.body(start)
        i = site - start
        assert 0 <= i <= len(code)-5 and code[i] == 0xe8 and pc(code, start, i+1) == va
        item = dict(start=hex(start), end=hex(start+len(code)), site=hex(site),
                    fde=hex(node.frames[start]["fde"]), call=code[i:i+5].hex())
        if start in named:
            tag, k, field, adjustment = named[start]
            j = 17 if k == 487 else 20
            assert code[j-3:j].hex() == "488d15" and code[k-3:k].hex() == "488d35"
            assert node.read(pc(code, start, j), len(tag)) == tag.encode()
            assert code[j+9:j+14] == b"\xb9" + len(tag).to_bytes(4, "little")
            assert node.read(pc(code, start, k), len(field)) == field.encode()
            assert code[k+7:k+12] == b"\xba" + len(field).to_bytes(4, "little")
            assert code[k+12] == 0xe8 and pc(code, start, k+13) == 0x4713ba0
            assert code[k+27:k+31].hex() == adjustment
            item.update(tag=tag, field=field, block=code[k-3:i+5].hex())
        out.append(item)
    return out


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
            line, col = {805: (664, 42), 967: (2022, 9), 980: (2032, 9)}[k]
            if not target:
                line += 8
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
            if call == k - 2:
                assert body[call:k] == bytes.fromhex("ff15")
            else:
                assert body[k-3:k] == bytes.fromhex("488b2d")
                assert body[call:call+2] == bytes.fromhex("ffd5")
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
            if name in s.name and "9serialize" in s.name and s["st_size"]]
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
    negative = Image(folder / "swap/tagged_arm_rmp")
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
            h, = arms.helper_checks(folder, "ordinary", node, [info], [row]).values()
            helpers[hex(dst)] = h
            h["linked_start"] = hex(addr)
            if dst == 0x3ee77f0:
                wrapper = im.body(addr)
                assert len(wrapper) == 43 and wrapper[21] == 0xe9
                end = pc(wrapper, addr, 22)
                tail, = [s for s in im.elf.get_section_by_name(".symtab").iter_symbols()
                         if s["st_value"] == end and "serialize_uint" in s.name]
                assert tail["st_size"] == len(im.body(end))
                h["tail"] = dict(wrapper=wrapper.hex(), dest=hex(end), symbol=tail.name,
                                 length=len(im.body(end)), sha256=digest(im.body(end)))
            if "relocations" in h:
                h["linked_diffs"] = compare(im.body(addr), node.body(dst), h["relocations"])["non_relocation_difference_offsets"]
            if node.frames[dst]["lsda"] is None and im.frames[addr]["lsda"] is None:
                h["unwind"] = node.unwind(dst)
                h["compiled_unwind"] = im.unwind(addr)
        sym, = [s for s in negative.elf.get_section_by_name(".symtab").iter_symbols()
                if name in s.name and "9serialize" in s.name and s["st_size"]]
        control = negative.body(sym["st_value"])
        assert len(control) == sym["st_size"] == len(target)
        records.append(dict(start=va, end=va+len(raw), name=name, symbol=symbol, source_offset=len(blob),
                            target_body_sha256=digest(target), source_body_sha256=digest(raw),
                            callers=callers(node, va), target_fde=hex(node.frames[va]["fde"]),
                            unwind=node.unwind(va), bindings=refs, compiled_bindings=linked,
                            helpers=helpers, comparison=metrics, relocations=rows,
                            control=dict(swap_hex=control.hex(), sha256=digest(control))))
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
        assert callers(node, va) == r["callers"] and r["name"] == TARGETS[va][0]
        assert bindings(node, va, rows, r["name"], True) == r["bindings"]
        assert {int(h["target"], 16) for h in r["helpers"].values()} == {dst for _, dst in layout(r["name"])[1].values()}
        for h in r["helpers"].values():
            dst = int(h["target"], 16)
            assert h["target_sha256"] == digest(node.body(dst))
            assert h["target_length"] == len(node.body(dst))
            sizes = {0x4662540: (344, 346), 0x3ee77f0: (43, 330), 0x43bd910: (127, 142)}
            if dst in sizes:
                assert (h["compiled_length"], h["target_length"]) == sizes[dst]
            else:
                assert h["compiled_length"] == h["target_length"]
                assert h["non_reloc_diffs"] == h["linked_diffs"]
            if "unwind" in h:
                assert node.unwind(dst) == h["unwind"]
            print(hex(dst), "build and node sizes", h["compiled_length"], h["target_length"],
                  "unmasked differences", h.get("non_reloc_diffs", "unequal lengths"),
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
        scalar, byte = node.body(0x3ee77f0), node.body(0x4662540)
        assert node.read(pc(scalar, 0x3ee77f0, 80), 3) == b"0x0"
        assert pc(scalar, 0x3ee77f0, 146) == 0x64e4d08 and node.relative[0x64e4d08] == 0x2eabb50
        for k in (93, 184):
            assert pc(scalar, 0x3ee77f0, k) == 0x46708b0
        assert pc(byte, 0x4662540, 21) == 0x4713ba0 and byte[39:42].hex() == "0fb62b"
        for k in (118, 163):
            assert pc(byte, 0x4662540, k) == 0x7d9d8e
        assert node.read(0x7d9d8e, 200) == "".join(f"{x:02}" for x in range(100)).encode()
        for i in (260, 456):
            assert target[i-13:i-3].hex() == "be42000000b920000000"
            assert target[i+5:i+10].hex() == "4885c00f85" and pc(target, va, i+10) == va+738
        assert target[475:479].hex() == "4883c340"
        # Changing the first scalar also changes later instruction boundaries.
        # Compare the first load before any displaced instructions or relocation sites.
        swap = bytes.fromhex(r["control"]["swap_hex"])
        assert digest(swap) == r["control"]["sha256"] and len(swap) == len(target)
        assert target[190:194].hex() == "488b4318" and swap[190:194].hex() == "488b4338"
        assert not compare(swap, target, rows)["relocation_qualified"] and 193 not in mask
        print("Swapped fields rejected at +193", swap[190:194].hex(), "vs", target[190:194].hex())


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    source, evidence = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, r in enumerate(records):
        va = r["start"]
        windows.append(dict(id=WINDOW_PREFIX + "%x" % va, label=f"Pretty JSON Signature::serialize ({hex(va)})",
            target="node115", component="action-wire", start=va, end=r["end"],
            target_body_sha256=r["target_body_sha256"], evidence=evidence,
            source=dict(path=source, encoding="binary", offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
            source_kind="first-party clean-room rebuild, rustc 1.95.0 ThinLTO",
            boundary_basis="Complete node #115 .text FDE and equal symbol extent, CIE and CFI equal, no LSDA. Borrowed serde_json writer, two big-endian scalars and one byte field. Helper gaps in census.",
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
