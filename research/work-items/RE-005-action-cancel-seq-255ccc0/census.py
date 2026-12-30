"""RE-005 #3912. Node #115 static comparison of pretty JSON cancellation rows."""
import argparse
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "writers", ROOT / "research/work-items/RE-005-action-pretty-25e33a0/census.py")
writers = importlib.util.module_from_spec(spec)
spec.loader.exec_module(writers)
arms = writers.arms
Image, SHA, digest, pc, compare = arms.Image, arms.SHA, arms.digest, arms.pc, arms.compare

WINDOW_PREFIX = "node115-aw-pretty-cancel-rows-"
OID = 0x255ccc0
CLOID = 0x2524b60
# variant, parent, dispatcher call, extent, relocation count, split control
CASES = {OID: ("oid", 0x25e5ac0, 0x2bca8ee, 1739, 38, 1922),
         CLOID: ("cloid", 0x25e2570, 0x2bca46f, 1688, 33, 1844)}


def layout(va):
    words = {491: "a", 643: "o", 1527: "internal error: entered unreachable code"}
    key = ("serialize_key", 0x26077c0)
    add = ("panic_const_add_overflow", 0x1681da0)
    sub = ("panic_const_sub_overflow", 0x1681e40)
    calls = {496: key, 648: key, 569: ("6digits", 0x243bf10), 724: ("6digits", 0x243c060),
             1545: ("panic", 0x1680e60), 1696: add, 1709: sub, 1722: add, 1735: sub}
    for k in (315, 896, 986, 1019, 1056, 1092, 1129, 1168, 1204, 1240, 1276, 1441, 1569, 1605, 1641, 1674):
        calls[k] = ("do_reserve_and_handle", 0x231e050)
    locations = {1534: (0x6433bb0, (664, 42), (2340, 5)), 1690: (0x64338e8, (2022, 9), (2044, 9)),
                 1703: (0x64338b8, (2032, 9), (2054, 9)), 1716: (0x64338d0, (1979, 9), (1997, 9)),
                 1729: (0x6433900, (1989, 9), (2011, 9))}
    slots = {1545: 0x64df730, 1696: 0x64df520, 1709: 0x64df848, 1722: 0x64df520, 1735: 0x64df848}
    if va == CLOID:
        words = {475: "asset", 624: "cloid", 1464: words[1527]}
        calls = {480: key, 629: key, 553: ("6digits", 0x243bf10), 733: ("serialize_raw", 0x2630fd0),
                 1482: ("panic", 0x1680e60), 1645: add, 1658: sub, 1671: add, 1684: sub}
        for k in (328, 859, 952, 988, 1025, 1061, 1097, 1133, 1172, 1214, 1405, 1509, 1545, 1584, 1623):
            calls[k] = ("do_reserve_and_handle", 0x231e050)
        loc = dict(zip((1471, 1639, 1652, 1665, 1678), locations.values(), strict=True))
        got = dict(zip((1482, 1645, 1658, 1671, 1684), slots.values(), strict=True))
        return words, calls, loc, got, (113,)
    return words, calls, locations, slots, (351, 615, 770, 927, 1402)


def symbol(im, marker):
    s, = [s for s in im.elf.get_section_by_name(".symtab").iter_symbols()
          if marker in s.name and s["st_size"] and s["st_info"]["type"] == "STT_FUNC"]
    assert s["st_size"] == len(im.body(s["st_value"]))
    return s


def caller(im, start, va, target):
    _, parent, site, *_ = CASES[va]
    variant = "Cancel" if va == OID else "CancelByCloid"
    if target:
        via = start
        assert 0x2bc95f0 <= site-95 < site+5 <= im.frames[0x2bc95f0]["end"]
    else:
        parent = symbol(im, "12CancelAction9serialize")["st_value"]
        via = symbol(im, "4arms7records")["st_value"]
        jump = im.body(via)
        assert len(jump) == 5 and jump[0] == 0xe9 and pc(jump, via, 1) == start
        site = symbol(im, "4arms5write17h")["st_value"] + 95
    block = im.read(site-95, 100)
    assert block[95] == 0xe8 and pc(block, site-95, 96) == parent
    assert not target or block[:4].hex() == "4883c708"
    literals = {}
    for k, word in zip((7, 27, 48, 69), ("Action", variant, "type", "c"+variant[1:])):
        dst = pc(block, site-95, k)
        end = k + (17 if k == 7 else 18)
        assert block[k-3:k].hex() == "488d05" and im.read(dst, len(word)) == word.encode()
        assert int.from_bytes(block[end-4:end], "little") == len(word)
        literals[word] = hex(dst)
    body = im.body(parent)
    offset, = [i for i in range(len(body)-4) if body[i] == 0xe8 and pc(body, parent, i+1) == via]
    if target:
        assert len(body) == 780 and offset == 195 and body[200:205].hex() == "4885c00f85"
        assert im.read(pc(body, parent, 116), 7) == b"cancels"
        assert im.read(pc(body, parent, 38), len(variant)+6) == (variant+"Action").encode()
        other = CASES[CLOID if va == OID else OID][1]
        assert via != pc(im.body(other), other, 196)
    return dict(dispatch=hex(site), literals=literals, block_hex=block.hex(),
                parent=hex(parent), length=len(body), offset=offset, via=hex(via), sequence=hex(start))


def candidate(folder):
    im = Image(folder / "tagged_arm_rmp")
    s = symbol(im, "11collect_seq")
    name = ".text." + s.name
    objects = [arms.ELFFile(arms.BytesIO(p.read_bytes()))
               for p in folder.glob("tagged_arm_rmp.tagged_arm_rmp.*.rcgu.o")]
    obj, = [o for o in objects if o.get_section_by_name(name)]
    sec = obj.get_section_by_name(name)
    sym, = [x for x in obj.get_section_by_name(".symtab").iter_symbols() if x.name == s.name]
    assert sym["st_value"] == 0 and sym["st_size"] == sec["sh_size"] == s["st_size"]
    tab = obj.get_section_by_name(".rela" + name)
    symbols = obj.get_section(tab["sh_link"])
    rows = []
    for r in tab.iter_relocations():
        ref = symbols.get_symbol(r["r_info_sym"])
        label = ref.name or obj.get_section(ref["st_shndx"]).name
        assert r["r_info_type"] in (2, 4, 9) and r["r_addend"] == -4
        rows.append(dict(offset=r["r_offset"], width=4, kind=r["r_info_type"], addend=-4, symbol=label))
    return im, s["st_value"], s.name, sec.data(), rows


def bindings(image, start, rows, va, target):
    body = image.body(start)
    words, calls, locations, slots, copies = layout(va)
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
            assert r["kind"] == 2 and (not target or dst == locations[k][0])
            length = int.from_bytes(image.read(dst+8, 8), "little")
            path = image.read(image.relative[dst], length)
            line, col = locations[k][1 if target else 2]
            assert path.endswith(b"/src/ser.rs") and image.read(dst+16, 8) == arms.struct.pack("<II", line, col)
            ref.update(path_length=length, path_digest=digest(path), line=line, column=col)
        elif k in copies:
            assert r["kind"] == 9 and r["symbol"] == "memcpy"
            assert not target or dst == 0x64df508
            table = image.elf.get_section_by_name(".rela.dyn")
            rel, = [rel for rel in table.iter_relocations() if rel["r_offset"] == dst]
            assert rel["r_info_type"] == 6 and rel["r_addend"] == 0
            assert image.elf.get_section(table["sh_link"]).get_symbol(rel["r_info_sym"]).name == "memcpy"
            if va == CLOID:
                assert body[k-3:k].hex() == "488b1d"
                sites = [0x15d, 0x255, 0x37d, 0x558]
                assert all(body[i:i+2].hex() == "ffd3" for i in sites)
            else:
                sites = [k-2]
                assert body[k-2:k].hex() == "ff15"
            ref.update(external="memcpy", kind="GLOB_DAT", indirect_call_offsets=sites)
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


def rebuild(node, folder):
    blob, records = bytearray(), []
    for va, (variant, *_) in CASES.items():
        raw, record = build_one(node, folder / variant, va, len(blob))
        blob.extend(raw)
        records.append(record)
    return bytes(blob), dict(target_sha256=SHA, records=records)


def build_one(node, folder, va, offset):
    _, _, _, length, count, split = CASES[va]
    im, start, name, raw, rows = candidate(folder / "ordinary")
    target = node.body(va)
    assert len(raw) == len(target) == length and len(rows) == count
    assert im.unwind(start) == node.unwind(va)
    refs = bindings(node, va, rows, va, True)
    linked = bindings(im, start, rows, va, False)
    helpers = writers.helper_pairs(node, im, folder, refs, linked, rows)
    assert compare(im.body(start), target, rows)["relocation_qualified"]
    control = candidate(folder / "split")[3]
    assert len(control) == split
    record = dict(start=va, end=va+len(raw), name=name, source_offset=offset,
                  target_body_sha256=digest(target), source_body_sha256=digest(raw),
                  caller=caller(node, va, va, True), compiled_caller=caller(im, start, va, False),
                  target_fde=hex(node.frames[va]["fde"]), unwind=node.unwind(va),
                  bindings=refs, compiled_bindings=linked, helpers=helpers,
                  comparison=compare(raw, target, rows), relocations=rows,
                  split=dict(length=len(control), sha256=digest(control)))
    return raw, record


def verify(node, blob, doc):
    assert doc["target_sha256"] == SHA and [r["start"] for r in doc["records"]] == list(CASES)
    offset = 0
    for r in doc["records"]:
        va = r["start"]
        length = CASES[va][3]
        assert offset == r["source_offset"]
        verify_one(node, blob[offset:offset+length], va, r)
        offset += length
    assert len(blob) == offset


def verify_one(node, raw, va, r):
    target, rows = node.body(va), r["relocations"]
    assert r["end"] == va + len(raw) == node.frames[va]["end"] and len(rows) == CASES[va][4]
    assert digest(raw) == r["source_body_sha256"] and digest(target) == r["target_body_sha256"]
    assert node.unwind(va) == r["unwind"] and r["target_fde"] == hex(node.frames[va]["fde"])
    assert caller(node, va, va, True) == r["caller"]
    assert bindings(node, va, rows, va, True) == r["bindings"]
    # Vector data/count, empty branch, stride, two loads, and two closing paths.
    checks = [(0x255ccdf, "488b6e084c8b7e10"), (0x255cd07, "c604305b"),
                     (0x255cd12, "4d85ff0f845005000049c1e704"), (0x255cd4f, "4883c510"),
                     (0x255cef0, "8b7d08"), (0x255cf8a, "488b7d00"),
                     (0x255d1f4, "42c604380a"), (0x255d26b, "49895c2418"),
                     (0x255d27d, "c604305d"), (0x255d28a, "4d897e10"), (0x255d297, "42c604385d")]
    if va == CLOID:
        checks = [(0x2524b7c, "488b6e084c8b7610"), (0x2524ba4, "c604305b"),
                  (0x2524baf, "4d85f60f84760400004b8d04b6"), (0x2524bfd, "4883c514"),
                  (0x2524d80, "8b7d10"), (0x2524e27, "be22000000b910000000488d7c24304889ea4d89e0"),
                  (0x252502e, "48895f18"), (0x252503f, "c604305d"),
                  (0x2525077, "42c604380a"), (0x25250f8, "42c604385d")]
    for at, code in checks:
        assert node.read(at, len(code)//2).hex() == code
    assert {int(h["target"], 16) for h in r["helpers"]} == {dst for _, dst in layout(va)[1].values()}
    for h in r["helpers"]:
        dst = int(h["target"], 16)
        assert h["target_sha256"] == digest(node.body(dst))
        assert h["target_length"] == len(node.body(dst))
        if "relocations" in h:
            assert h["non_reloc_diffs"] == h["linked_diffs"]
        if "tail_comparison" in h:
            t = h["tail_comparison"]
            assert t["target_sha256"] == h["target_sha256"]
            print("u32 tail", hex(dst), "fixed differences", t["linked_diffs"],
                  "CFI equal", h["tail_unwind"] == node.unwind(dst))
        if "unwind" in h:
            assert node.unwind(dst) == h["unwind"]
        print(hex(dst), "build and node sizes", h["compiled_length"], h["target_length"],
              "unmasked differences", h.get("non_reloc_diffs", "not compared"),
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
    assert r["split"]["length"] == CASES[va][5]
    print("Split close control", r["split"]["length"], r["split"]["sha256"])
    print(CASES[va][0], len(rows), "bindings checked. Opposite parent rejected.")


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    source, evidence = base + "/bodies.bin", base + "/census.json"
    assert [r["start"] for r in records] == list(CASES)
    windows = []
    for i, r in enumerate(records):
        va = r["start"]
        assert r["comparison"]["relocation_qualified"]
        windows.append(dict(id=WINDOW_PREFIX + "%x" % va,
            label=f"serde_core Serializer::collect_seq for pretty {CASES[va][0]} cancellation rows ({hex(va)})",
            target="node115", component="action-wire", dependency="vendored-crates", start=va, end=r["end"],
            target_body_sha256=r["target_body_sha256"], evidence=evidence,
            source=dict(path=source, encoding="binary", offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
            source_kind="serde_core with independently authored Cancel and adapted serde_json, rustc 1.95.0 ThinLTO",
            boundary_basis="Complete node #115 .text FDE and equal symbol extent, CIE and CFI equal, no LSDA. Checked caller, array branches, keys and helpers. Helper and diagnostic gaps in census.",
            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={source: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--builds", type=Path, nargs=2)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit('assertions required')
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
        saved = json.loads(census.read_text(encoding="utf-8"))
        assert blob == bodies.read_bytes() and writers.replay_view(doc) == writers.replay_view(saved)
        verify(node, blob, doc)


    verify(node, bodies.read_bytes(), json.loads(census.read_text(encoding="utf-8")))
