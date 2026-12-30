"""RE-005 #3912. Pretty JSON ForceIncreaseEpoch, static ELF comparison only."""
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

WINDOW_PREFIX = "node115-aw-pretty-force-epoch-"
TARGETS = {0x421C5B0: ("ForceIncreaseEpoch", 0x36AFFF8)}
LENGTHS = {"ForceIncreaseEpoch": 751}


def layout(name):
    assert name == "ForceIncreaseEpoch"
    panic = "internal error: entered unreachable code"
    words = {20: name+"Action", 104: "validatorsAndSignatures", 205: "newActiveEpoch",
             298: "nonce", 426: "\n", 554: "}", 617: panic}
    calls = {41: ("serialize_struct", 0x471ba50), 117: ("serialize_key", 0x4713ba0),
             184: ("Validators", 0x3c6f410), 218: ("serialize_key", 0x4713ba0),
             286: ("write_u64", 0x43cdf40), 311: ("serialize_key", 0x4713ba0),
             379: ("write_u64", 0x43cdf40), 439: ("write_part", 0x3d984d0),
             567: ("write_part", 0x3d984d0), 608: ("syntax", 0x5c54800),
             635: ("panic", 0x1680e60), 747: ("panic_const_sub_overflow", 0x1681e40)}
    for pos in (541, 659, 692, 725):
        calls[pos] = ("do_reserve_and_handle", 0x43bd910)
    locations = {624: 0x6493ad0, 741: 0x6484870}
    slots = {608: 0x64e0b08, 635: 0x64df730, 747: 0x64df848}
    return words, calls, locations, slots, {468: 504}


def caller(node, va):
    name, site = TARGETS[va]
    start = site - 95
    assert 0x36aef70 <= start < site + 5 <= node.frames[0x36aef70]["end"]
    block = node.read(start, 100)
    assert block[:4] == bytes.fromhex("4883c708") and block[95] == 0xe8 and pc(block, start, 96) == va
    refs = {}
    for k, word in zip((7, 27, 48, 69), ("Action", name, "type", "ForceIncreaseEpochAction")):
        assert block[k-3:k] == bytes.fromhex("488d05")
        dst = pc(block, start, k)
        assert node.read(dst, len(word)) == word.encode()
        end = k + (17 if k == 7 else 18)
        assert int.from_bytes(block[end-4:end], "little") == len(word)
        refs[word] = hex(dst)
    return dict(site=hex(site), literals=refs, block_hex=block.hex())


def compiled_caller(im, va):
    sym, = [s for s in im.elf.get_section_by_name(".symtab").iter_symbols()
            if "to_vec_pretty" in s.name and s["st_size"]]
    base = sym["st_value"]
    body = im.body(base)
    offset, = [i for i, b in enumerate(body[:-4]) if b == 0xe8 and pc(body, base, i+1) == va]
    start = base + offset - 105
    assert im.read(start+102, 3).hex() == "4c89f7"
    data = im.read(start, 110)
    refs = {}
    for k, word in zip((3, 24, 45, 66), ("Action", "ForceIncreaseEpoch", "type", "ForceIncreaseEpochAction")):
        assert data[k-3:k] == bytes.fromhex("488d05")
        addr = pc(data, start, k)
        assert im.read(addr, len(word)) == word.encode()
        end = k + 18
        assert int.from_bytes(data[end-4:end], "little") == len(word)
        refs[word] = hex(addr)
    return dict(site=hex(base+offset), literals=refs, block_hex=data.hex())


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
            line, col = {624: (664, 42), 741: (2032, 9)}[k]
            if not target:
                line += 27 if k == 624 else 15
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


def nested(image, address, target, copy_slot):
    body = image.body(address)
    if target == 0x3c6f410:
        assert len(body) == 207 and body[197] == 0xe8
        for k, code in [(112, "486bfa68"), (119, "486bc968"), (126, "496bd068")]:
            assert body[k:k+4].hex() == code
        dst = pc(body, address, 198)
        return dict(stride=104, call=hex(dst), length=len(image.body(dst)),
                    sha256=digest(image.body(dst)), fde=hex(image.frames[dst]["fde"]))
    assert target == 0x43cdf40 and len(body) == 434
    pairs, = {pc(body, address, k) for k in (51, 258, 289)}
    data = image.read(pairs, 200)
    assert data == "".join(f"{x:02}" for x in range(100)).encode()
    assert pc(body, address, 354) == copy_slot
    return dict(table=hex(pairs), sha256=digest(data), memcpy=hex(copy_slot))


def rebuild(node, folder):
    blob, records = bytearray(), []
    negative = Image(folder / "short/tagged_arm_rmp")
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
            if dst in (0x3c6f410, 0x43cdf40):
                h["node"] = nested(node, dst, dst, 0x64df508)
                copy, = [int(x["target"], 16) for x in linked if "external" in x]
                h["build"] = nested(im, addr, dst, copy)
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
        assert bad == [93, 96]
        records.append(dict(start=va, end=va+len(raw), name=name, symbol=symbol, source_offset=len(blob),
                            target_body_sha256=digest(target), source_body_sha256=digest(raw),
                            caller=caller(node, va), compiled_caller=compiled_caller(im, start), target_fde=hex(node.frames[va]["fde"]),
                            unwind=node.unwind(va), bindings=refs, compiled_bindings=linked,
                            helpers=helpers, comparison=metrics, relocations=rows,
                            control=dict(map_projection=False, length=len(control), sha256=digest(control),
                                         differences=bad, instructions=control[93:101].hex())))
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
            sizes = {0x471ba50: (781, 784), 0x4713ba0: (515, 520),
                     0x43bd910: (127, 142), 0x3d984d0: (108, 106)}
            if dst in (0x3c6f410, 0x43cdf40):
                assert nested(node, dst, dst, 0x64df508) == h["node"]
                if dst == 0x3c6f410:
                    assert h["node"]["call"] == "0x4606ce0"
                    assert h["node"]["length"] == 1902 and h["build"]["length"] == 4059
                    base = 0x4606ce0
                    loop = node.body(base)
                    assert node.read(0x460700a, 10).hex() == "be42000000b920000000"
                    for site, callee in [(0x4607026, 0x3ee7590), (0x46070dd, 0x46e1120)]:
                        assert loop[site-base] == 0xe8 and pc(loop, base, site-base+1) == callee
                        print("Sequence call", hex(site), hex(callee), loop[site-base:site-base+5].hex())
                else:
                    assert h["build"]["sha256"] == h["node"]["sha256"]
            if dst in sizes:
                assert (h["compiled_length"], h["target_length"]) == sizes[dst]
            else:
                assert h["compiled_length"] == h["target_length"]
                assert h["non_reloc_diffs"] == h["linked_diffs"] == []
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
        assert target[93:101].hex() == "3c010f84e7010000"
        assert target[177:183].hex() == "4889df4c89f6"
        assert target[188:193].hex() == "4885c00f85" and pc(target, va, 193) == 0x421c7ed
        assert target[281:285].hex() == "488b7320" and target[374:378].hex() == "488b7328"
        assert target[403:408].hex() == "4d85ed0f84" and pc(target, va, 408) == va+738
        for value in (0, 1):
            assert (value == 1) == bool(value & 1)
        assert target[50:54].hex() == "3c02750a"
        assert r["control"]["map_projection"] is False
        assert r["control"]["length"] == len(target)
        assert r["control"]["instructions"] == "a8010f85e7010000"
        assert r["control"]["differences"] == [93, 96]
        print("Implicit map control", r["control"])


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
            boundary_basis="Complete node #115 .text FDE and equal symbol extent, CIE and CFI equal, no LSDA. Borrowed serde_json writer, outlined key and decimal helper, explicit map projection and outlined sequence traversal. Helper gaps in census.",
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
