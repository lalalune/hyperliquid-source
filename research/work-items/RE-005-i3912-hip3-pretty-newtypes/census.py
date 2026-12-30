"""RE-005 #3912. Two shared tagged pretty newtype writers. Static ELF only."""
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

WINDOW_PREFIX = "node115-aw-hip3-pretty-newtypes-"
TARGETS = {0x471daf0: ("funding", 0x36a90b7), 0x471ec30: ("disableDex", 0x36a87d8)}
LENGTHS = {"funding": 1071, "disableDex": 1020}


def layout(name):
    n = LENGTHS[name]
    funding = n == 1071
    pos = 780 if funding else 648
    words = {pos: "internal error: entered unreachable code"}
    calls = {119: ("serialize_key", 0x4713ba0), 225: ("format_escaped_str_contents", 0x46708b0),
             274: ("serialize_key", 0x4713ba0), pos+18: ("panic", 0x1680e60),
             n-17: ("panic_const_add_overflow", 0x1681da0), n-4: ("panic_const_sub_overflow", 0x1681e40)}
    if funding:
        calls[546] = ("collect_seq", 0x463a930)
        reserve = (718, 825, 861, 894, 927, 960, 996, 1032)
    else:
        calls[385] = calls[225]
        reserve = (589, 693, 729, 762, 795, 828, 870, 909, 945, 981)
    for k in reserve:
        calls[k] = ("do_reserve_and_handle", 0x43bd910)
    locations = {pos+7: 0x6493ad0, n-23: 0x6493878, n-10: 0x6493848}
    slots = {pos+18: 0x64df730, n-17: 0x64df520, n-4: 0x64df848}
    return words, calls, locations, slots, {652: 680} if funding else {512: 552}


def caller(node, va):
    name, site = TARGETS[va]
    result = []
    def literal(block, base, k, word):
        dst = pc(block, base, k)
        assert node.read(dst, len(word)) == word.encode()
        return hex(dst)

    def edge(base, start, site, dst):
        assert base <= start < site+5 <= node.frames[base]["end"]
        b = node.read(start, site+5-start)
        assert b[-5] == 0xe8 and pc(b, start, len(b)-4) == dst
        result.append(dict(frame=hex(base), start=hex(start), site=hex(site), target=hex(dst), code=b.hex()))
        return b

    def outer(site, dst, name, tag):
        start = site-91
        b = edge(0x36aef70, start, site, dst)
        refs = {}
        for k, word in zip((3, 23, 44, 65), ("Action", name, "type", tag)):
            assert b[k-3:k].hex() == "488d05"
            end = k + (17 if k == 3 else 18)
            assert int.from_bytes(b[end-4:end], "little") == len(word)
            refs[word] = literal(b, start, k, word)
        result[-1]["literals"] = refs

    outer(0x36b1486, 0x36a8550, "Hip3Deploy", "perpDeploy")
    edge(0x36a8550, site-45, site, va)
    assert node.read(site-1, 1) == b"\x53"
    arms_seen = []
    blocks = [(site-45, 14, "disableDex")] if name == "disableDex" else [
        (site-45, 8, "setFundingMultipliers"), (0x36a89e2, 9, "setFundingInterestRates"),
        (0x36a905c, 10, "setFundingClamps")]
    for start, index, key in blocks:
        b = node.read(start, 44)
        assert b[:11].hex() == "4883c3084883ec08488d05" and b[15:18].hex() == "4c8d05"
        assert b[22:29].hex() == "ba1000000041b9" and int.from_bytes(b[29:33], "little") == len(key)
        assert b[33:40].hex() == "4889f74889c6b9" and int.from_bytes(b[40:], "little") == index
        end = start+44
        if end != site-1:
            jump = node.read(end, 5)
            if jump[0] == 0xe9:
                assert pc(jump, end, 1) == site-1
            else:
                jump = jump[:2]
                assert jump[0] == 0xeb and end+2+jump[1] == site-1
            b += jump
        arms_seen.append(dict(start=hex(start), index=index, key=key, code=b.hex(),
            enum_va=literal(b, start, 11, "Hip3DeployAction"), key_va=literal(b, start, 18, key)))
    result[-1]["arms"] = arms_seen
    if name == "funding":
        outer(0x36b0549, 0x46bd4e0, "VoteGlobal", "VoteGlobalAction")
        start = 0x46be66e-25
        b = edge(0x46bd4e0, start, 0x46be66e, va)
        assert b[:11].hex() == "4883c3084883ec084c8d05" and b[15:25].hex() == "41b9010000004889f753"
        result[-1]["literals"] = {"u": literal(b, start, 11, "u")}
    return result


def compiled_caller(im, name):
    sym, = [s for s in im.elf.get_section_by_name(".symtab").iter_symbols()
            if "Hip3DeployAction" in s.name and "9serialize" in s.name and s["st_size"]]
    base = sym["st_value"]
    body = im.body(base)
    key, index = ("setFundingMultipliers", 8) if name == "funding" else ("disableDex", 14)
    sites = []
    for off in range(33, len(body)-4):
        if body[off] != 0xe8 or body[off-5:off] != b"\xb9"+index.to_bytes(4, "little"):
            continue
        block = body[off-33:off+5]
        assert block[:3].hex() == "488d35" and block[7:10].hex() == "4c8d05"
        assert block[14:21].hex() == "ba1000000041b9"
        assert int.from_bytes(block[21:25], "little") == len(key)
        for k, word in [(3, "Hip3DeployAction"), (10, key)]:
            assert im.read(pc(block, base+off-33, k), len(word)) == word.encode()
        dest = pc(body, base, off+1)
        sites.append(dict(site=hex(base+off), code=block.hex(), key=key, index=index, dest=hex(dest)))
    site, = sites
    return site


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
            line, col = {0x6493ad0: (664, 42), 0x6493878: (2022, 9), 0x6493848: (2032, 9)}[locations[k]]
            if not target:
                line += 27 if locations[k] == 0x6493ad0 else 15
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
            if call == 680:
                assert body[k-3:k].hex() == "4c8b2d" and body[call:call+3].hex() == "41ffd5"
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
            if "TaggedSerializer" in s.name and "serialize_newtype_variant" in s.name and s["st_size"] == LENGTHS[name]]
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
    vector = Image(folder / "vector/tagged_arm_rmp")
    negative = Image(folder / "indirect/tagged_arm_rmp")
    for va, (name, _) in TARGETS.items():
        im, start, symbol, raw, rows = candidate(folder / "ordinary", name)
        site = compiled_caller(im, name)
        assert site["dest"] == hex(start)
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
            if "relocations" in h:
                h["linked_diffs"] = compare(im.body(addr), node.body(dst), h["relocations"])["non_relocation_difference_offsets"]
            if node.frames[dst]["lsda"] is None and im.frames[addr]["lsda"] is None:
                h["unwind"] = node.unwind(dst)
                h["compiled_unwind"] = im.unwind(addr)
        sym, = [s for s in negative.elf.get_section_by_name(".symtab").iter_symbols()
                if "TaggedSerializer" in s.name and "serialize_newtype_variant" in s.name and s["st_size"] == LENGTHS[name]]
        control = negative.body(sym["st_value"])
        assert len(control) == sym["st_size"] == len(target)
        bad = compare(control, target, rows)["non_relocation_difference_offsets"]
        assert bad and all(39 <= i < 57 for i in bad), bad
        alt = compiled_caller(vector, name)
        altbody = vector.body(int(alt["dest"], 16))
        alt.update(length=len(altbody), sha256=digest(altbody))
        if name == "funding":
            alt.update(sequence=altbody[333:349].hex())
        records.append(dict(vector=alt, start=va, end=va+len(raw), name=name, symbol=symbol, source_offset=len(blob),
                            target_body_sha256=digest(target), source_body_sha256=digest(raw),
                            caller=caller(node, va), compiled_caller=site, linked_start=hex(start), target_fde=hex(node.frames[va]["fde"]),
                            unwind=node.unwind(va), bindings=refs, compiled_bindings=linked,
                            helpers=helpers, comparison=metrics, relocations=rows,
                            control=dict(inner_writer=False, length=len(control), sha256=digest(control),
                                         differences=bad, instructions=control[39:57].hex())))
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
            if dst in (0x463a930, 0x43bd910):
                assert (h["compiled_length"], h["target_length"]) == (
                    (2788, 2080) if dst == 0x463a930 else (127, 142))
            else:
                assert h["non_reloc_diffs"] == h["linked_diffs"] == []
                assert h["unwind"] == h["compiled_unwind"]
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
        assert target[14:18].hex() == "4c8b6740" and target[39:57].hex() == "4d8b3c2448ffc0498944241841c644242000"
        assert target[23:29].hex() == "4883f8ff0f84" and pc(target, va, 29) == r["end"]-26
        assert r["control"]["length"] == len(target) and not r["control"]["inner_writer"]
        assert r["control"]["instructions"] == (target[43:57]+target[39:43]).hex()
        assert r["control"]["differences"] == [39+i for i, (a,b) in enumerate(
            zip(target[39:57], bytes.fromhex(r["control"]["instructions"]))) if a != b]
        if va == 0x471daf0:
            assert target[343:354].hex() == "498b074889c148f7d97124"
            for k, seq in [(449, "488d345248c1e604"), (460, "488d044048c1e004"), (471, "488d147f48c1e204")]:
                assert target[k:k+8].hex() == seq
            assert target[482:488].hex() == "41b802000000"
        else:
            assert target[341:349].hex() == "498b7608498b5610" and target[370:374].hex() == "c6040122"
        v = r["vector"]
        assert v["key"] == r["compiled_caller"]["key"] and v["index"] == r["compiled_caller"]["index"]
        assert v["length"] == (879 if va == 0x471daf0 else 869)
        if va == 0x471daf0:
            assert v["sequence"].startswith("498b7608498b56104c89ffe8")
        print("Vector control", v["key"], v["length"], v["sha256"])
        print("Indirect writer control", r["control"])


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    source, evidence = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, r in enumerate(records):
        va = r["start"]
        windows.append(dict(id=WINDOW_PREFIX + "%x" % va, label=f"Hip3Deploy pretty JSON {r['name']}, TaggedSerializer::serialize_newtype_variant",
            target="node115", component="action-wire", dependency="vendored-crates", start=va, end=r["end"],
            target_body_sha256=r["target_body_sha256"], evidence=evidence,
            source=dict(path=source, encoding="binary", offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
            source_kind="vendored serde 1.0.229 rebuild, rustc 1.95.0 ThinLTO",
            boundary_basis="Complete node #115 .text FDE and equal symbol extent, CIE and CFI equal, no LSDA. Hip3DeployAction payload dispatch, funding writer also used by VoteGlobalAction. Placement and helper differences in census.",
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
