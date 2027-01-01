"""RE-005 #3912. Pretty JSON Liquidate, static ELF comparison only."""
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

WINDOW_PREFIX = "node115-aw-pretty-liquidate-"
TARGETS = {0x46DAE30: ("Liquidate", 0x36B0902)}
LENGTHS = {"Liquidate": 1258}


def layout(name):
    assert name == "Liquidate"
    panic = "internal error: entered unreachable code"
    words = {20: "LiquidateAction", 104: "user", 239: "defaultLiquidator", 374: "request",
             476: "Isolated", 561: "asset", 606: ": ", 655: "Cross", 737: "liquidator_to_assets",
             782: ": ", 808: "null", 930: "\n", 1050: "}", 1087: panic, 1223: panic}
    calls = {41: ("serialize_struct", 0x471ba50), 632: ("digits", 0x46ef430),
             844: ("syntax", 0x5c54800), 860: ("arms..Map", 0x4525690),
             883: ("SerializeStructVariant$GT$3end", 0x4734790),
             1254: ("panic_const_sub_overflow", 0x1681e40)}
    for positions, label, address in [
        ((117, 252, 387, 579, 755), "serialize_key", 0x4713ba0),
        ((218, 353), "encode", 0x3ee7590), ((500, 679), "serialize_struct_variant", 0x4593400),
        ((616, 643, 792, 818, 943, 1063), "write_part", 0x3d984d0),
        ((1037, 1132, 1171, 1207), "do_reserve_and_handle", 0x43bd910),
        ((1105, 1241), "panic", 0x1680e60),
    ]:
        for pos in positions:
            calls[pos] = (label, address)
    locations = {1094: 0x6493ad0, 1230: 0x6494348, 1248: 0x6493848}
    slots = {844: 0x64e0b08, 1105: 0x64df730, 1241: 0x64df730, 1254: 0x64df848}
    return words, calls, locations, slots, {972: 1000}


def caller(node, va):
    name, site = TARGETS[va]
    start = site - 95
    assert 0x36aef70 <= start < site + 5 <= node.frames[0x36aef70]["end"]
    block = node.read(start, 100)
    assert block[:4] == bytes.fromhex("4883c708") and block[95] == 0xe8 and pc(block, start, 96) == va
    refs = {}
    for k, word in zip((7, 27, 48, 69), ("Action", name, "type", "liquidate")):
        assert block[k-3:k] == bytes.fromhex("488d05")
        dst = pc(block, start, k)
        assert node.read(dst, len(word)) == word.encode()
        end = k + (17 if k == 7 else 18)
        assert int.from_bytes(block[end-4:end], "little") == len(word)
        refs[word] = hex(dst)
    return dict(site=hex(site), literals=refs, block_hex=block.hex())


def compiled_caller(im, va):
    sym, = [s for s in im.elf.get_section_by_name(".symtab").iter_symbols()
            if "4arms5write17h" in s.name and s["st_size"]]
    base = sym["st_value"]
    body = im.body(base)
    assert len(body) == 105 and body[95] == 0xe8 and pc(body, base, 96) == va
    assert body[87:95].hex() == "48897424404889e6"
    refs = {}
    for k, word in zip((7, 27, 48, 69), ("Action", "Liquidate", "type", "liquidate")):
        assert body[k-3:k] == bytes.fromhex("488d05")
        dst = pc(body, base, k)
        assert im.read(dst, len(word)) == word.encode()
        end = k + (17 if k == 7 else 18)
        assert int.from_bytes(body[end-4:end], "little") == len(word)
        refs[word] = hex(dst)
    return dict(site=hex(base+95), literals=refs, block_hex=body.hex())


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
            original = {1094: (664, 42), 1230: (747, 42), 1248: (2032, 9)}
            profiled = {1094: (2329, 31), 1230: (776, 42), 1248: (2061, 9)}
            line, col = (original if target else profiled)[k]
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


def nested(image, address, target):
    body = image.body(address)
    if target == 0x4525690:
        assert len(body) == 219 and body[209] == 0xe8
        assert body[112:142].hex() == "488d3c7648c1e7044801d7488d0c4948c1e1044801d14b8d344048c1e604"
        dst = pc(body, address, 210)
        return dict(stride=48, call=hex(dst), length=len(image.body(dst)),
                    sha256=digest(image.body(dst)), fde=hex(image.frames[dst]["fde"]))
    assert target == 0x46ef430 and len(body) == 321
    pairs, = {pc(body, address, k) for k in (31, 232, 261)}
    data = image.read(pairs, 200)
    assert data == "".join(f"{x:02}" for x in range(100)).encode()
    return dict(table=hex(pairs), sha256=digest(data), bounds_check=body[273:279].hex())


def rebuild(node, folder):
    blob, records = bytearray(), []
    negative = Image(folder / "eager/tagged_arm_rmp")
    for va, (name, _) in TARGETS.items():
        im, start, symbol, raw, rows = candidate(folder / "ordinary", layout(name)[0][20])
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
            if row["symbol"].startswith(".text.unlikely."):
                row = dict(row, symbol=row["symbol"].removeprefix(".text.unlikely."))
            h, = arms.helper_checks(folder, "ordinary", node, [info], [row]).values()
            helpers[hex(dst)] = h
            h["linked_start"] = hex(addr)
            if dst in (0x4525690, 0x46ef430):
                h["node"] = nested(node, dst, dst)
                h["build"] = nested(im, addr, dst)
            if "relocations" in h:
                h["linked_diffs"] = compare(im.body(addr), node.body(dst), h["relocations"])["non_relocation_difference_offsets"]
            if node.frames[dst]["lsda"] is None and im.frames[addr]["lsda"] is None:
                h["unwind"] = node.unwind(dst)
                h["compiled_unwind"] = im.unwind(addr)
        sym, = [s for s in negative.elf.get_section_by_name(".symtab").iter_symbols()
                if layout(name)[0][20] in s.name and "9serialize" in s.name and s["st_size"]]
        control = negative.body(sym["st_value"])
        assert len(control) == sym["st_size"] == len(target)
        bad = compare(control, target, rows)["non_relocation_difference_offsets"]
        assert bad == list(range(266, 275))
        records.append(dict(start=va, end=va+len(raw), name=name, symbol=symbol, source_offset=len(blob),
                            target_body_sha256=digest(target), source_body_sha256=digest(raw),
                            caller=caller(node, va), compiled_caller=compiled_caller(im, start), target_fde=hex(node.frames[va]["fde"]),
                            unwind=node.unwind(va), bindings=refs, compiled_bindings=linked,
                            helpers=helpers, comparison=metrics, relocations=rows,
                            control=dict(deferred=False, length=len(control), sha256=digest(control),
                                         differences=bad, instructions=control[266:275].hex())))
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
        assert set(r["compiled_caller"]["literals"]) == set(r["caller"]["literals"])
        assert caller(node, va) == r["caller"] and r["name"] == TARGETS[va][0]
        assert bindings(node, va, rows, r["name"], True) == r["bindings"]
        assert {int(h["target"], 16) for h in r["helpers"].values()} == {dst for _, dst in layout(r["name"])[1].values()}
        for h in r["helpers"].values():
            dst = int(h["target"], 16)
            assert h["target_sha256"] == digest(node.body(dst))
            assert h["target_length"] == len(node.body(dst))
            sizes = {0x471ba50: (753, 784), 0x4713ba0: (515, 520),
                     0x43bd910: (127, 142), 0x3d984d0: (108, 106), 0x3ee7590: (279, 260),
                     0x4593400: (742, 843), 0x4734790: (432, 631)}
            if dst in (0x4525690, 0x46ef430):
                assert nested(node, dst, dst) == h["node"]
                if dst == 0x4525690:
                    assert h["node"]["call"] == "0x462c640"
                    assert h["node"]["length"] == 1870 and h["build"]["length"] == 2380
                    assert node.read(0x462c958, 10).hex() == "be2a000000b914000000"
                    for base, site, callee in [(0x462c640, 0x462c974, 0x3ee7590),
                                               (0x462c640, 0x462ca2d, 0x45f8db0),
                                               (0x45f8db0, 0x45f9008, 0x46ef430),
                                               (0x45f8db0, 0x45f9227, 0x46ef430)]:
                        loop = node.body(base)
                        assert loop[site-base] == 0xe8 and pc(loop, base, site-base+1) == callee
                        print("Sequence call", hex(site), hex(callee), loop[site-base:site-base+5].hex())
                else:
                    assert h["build"]["sha256"] == h["node"]["sha256"]
                    assert h["node"]["bounds_check"] == "4883f80a7710"
                    assert h["build"]["bounds_check"] == "4883f80b7310"
            if dst in sizes:
                assert (h["compiled_length"], h["target_length"]) == sizes[dst]
            else:
                assert h["compiled_length"] == h["target_length"]
                expected = [276, 277] if dst == 0x46ef430 else []
                assert h["non_reloc_diffs"] == h["linked_diffs"] == expected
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
        assert target[34:40].hex() == "41b803000000"
        for k in (204, 339):
            assert target[k:k+10].hex() == "be2a000000b914000000"
        assert target[131:135].hex() == "488d5320"
        assert target[266:275].hex() == "4c8b742408488d5334"
        assert target[429:439].hex() == "49bd0100000000000080"
        assert target[457:467].hex() == "488b2b498d45014839c5"
        assert target[467:469].hex() == "0f85" and pc(target, va, 469) == va+652
        for test in (509, 688):
            assert target[test:test+4].hex() == "3c020f84" and pc(target, va, test+4) == va+54
        for test in (547, 726):
            assert target[test:test+4].hex() == "3c010f84" and pc(target, va, test+4) == va+1220
        assert target[555:558].hex() == "8b5b08"
        assert target[796:801].hex() == "4c39ed7534"
        assert target[864:869].hex() == "4885c00f85" and pc(target, va, 869) == 0x46db25d
        assert target[892:899].hex() == "807c2401000f84" and pc(target, va, 899) == va+1067
        assert target[907:912].hex() == "4d85ed0f84" and pc(target, va, 912) == va+1245
        assert r["control"]["deferred"] is False
        assert r["control"]["length"] == len(target)
        assert r["control"]["instructions"] == "488d53344c8b742408"
        assert r["control"]["differences"] == list(range(266, 275))
        print("Eager address control", r["control"])


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    source, evidence = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, r in enumerate(records):
        va = r["start"]
        windows.append(dict(id=WINDOW_PREFIX + "%x" % va, label=f"Tagged pretty JSON {layout(r['name'])[0][20]}::serialize ({hex(va)})",
            target="node115", component="action-wire", start=va, end=r["end"],
            target_body_sha256=r["target_body_sha256"], evidence=evidence,
            source=dict(path=source, encoding="binary", offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
            source_kind="first-party clean-room rebuild, rustc 1.95.0 ThinLTO",
            boundary_basis="Complete node #115 .text FDE and equal symbol extent, CIE and CFI equal, no LSDA. Borrowed serde_json writer, outlined key and decimal helper, deferred defaultLiquidator borrow and outlined map traversal. Helper gaps in census.",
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
