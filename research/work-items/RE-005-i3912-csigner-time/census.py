"""RE-005 #3912. Check the nested Time serializer in CSignerAction statically."""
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

WINDOW_PREFIX = "node115-aw-csigner-time-"
VA = 0x45a08d0
# Offsets of the four-byte object operands, not instruction starts.
REFS = {
    36: (4, "collect_str", 0x4641080),
    56: (9, "_rjem_malloc", 0x64df480),
    105: (2, "Time", 0x459f78),
    132: (9, "_rjem_malloc", 0x64df480),
    211: (9, "handle_alloc_error", 0x64df490),
    229: (9, "handle_alloc_error", 0x64df490),
    242: (4, "drop_in_place", 0x46ecd10),
    250: (9, "panic_in_cleanup", 0x64df4c0),
    261: (4, "drop_in_place", 0x46ecd10),
    269: (4, "_Unwind_Resume", 0x63f0a50),
    275: (9, "panic_in_cleanup", 0x64df4c0),
}


def unwind(im, va):
    frame = im.frames[va]
    def record(addr):
        return im.read(addr, 4 + int.from_bytes(im.read(addr, 4), "little"))
    c, f = frame["cie"], frame["fde"]
    cie, fde = record(c), record(f)
    assert cie[9:14] == b"zPLR\0" and cie[18] == 0x9b and cie[23:25] == b"\x1b\x1b"
    slot = pc(cie, c, 19) - 4
    personality = im.relative[slot]
    assert fde[12:17].hex() == "1701000004"
    assert pc(fde, f, 17) - 4 == frame["lsda"]
    assert pc(fde, f, 8) - 4 == va
    lsda = im.read(frame["lsda"], 44)
    # No LPStart, indirect PC-relative type table ending at byte 44,
    # ULEB128 call-site table of 34 bytes, one catch-all.
    assert lsda[:5].hex() == "ff9b290122" and lsda[39:].hex() == "7f00000000"
    return dict(cie=cie.hex(), fde=fde.hex(), lsda=lsda.hex(), frame=frame,
                personality_slot=slot, personality=personality,
                personality_size=len(im.body(personality)), personality_sha256=digest(im.body(personality)))


def check_unwind(left, right):
    for key, skip in (("cie", set(range(19, 23))), ("fde", set(range(4, 12)) | set(range(17, 21))),
                      ("lsda", set())):
        a, b = (bytes.fromhex(x[key]) for x in (left, right))
        assert len(a) == len(b) and all(a[i] == v for i, v in enumerate(b) if i not in skip)
    assert left["personality_size"] == right["personality_size"] == 1439


def site(im, start, call, destination):
    assert start <= call - 23 and call + 5 <= im.frames[start]["end"]
    block = im.read(call - 23, 28)
    assert block[23] == 0xe8 and pc(block, call-23, 24) == destination
    assert block[-13:-8].hex() == "ba04000000"
    pos = block.index(bytes.fromhex("488d35"))
    string = pc(block, call-23, pos+3)
    assert im.read(string, 4) == b"Time"
    return dict(start=start, end=im.frames[start]["end"], site=call, text=string, block=block.hex())


def callers(node):
    block = node.read(0x36afe62, 100)
    assert block[95] == 0xe8 and pc(block, 0x36afe62, 96) == 0x46da510
    assert node.frames[0x36aef70]["end"] >= 0x36afec6
    for k, word in zip((7, 27, 48, 69), (b"Action", b"CSigner", b"type", b"CSignerAction")):
        assert node.read(pc(block, 0x36afe62, k), len(word)) == word
        end = k + (17 if k == 7 else 18)
        assert int.from_bytes(block[end-4:end], "little") == len(word)
    arm = node.body(0x46da510)
    assert arm[0x1f8:0x1fc].hex() == "4883c318"
    assert node.read(pc(arm, 0x46da510, 0x2f5), 10) == b"jail_until"
    assert arm[0x2fd:0x306].hex() == "48c74424080a000000"
    return dict(dispatch=block.hex(), sites=[site(node, a, p, VA) for a, p in [
        (0x46da060, 0x46da328), (0x46da510, 0x46da768), (0x46da980, 0x46dac48)]])


def references(im, va, rows):
    body, out = im.body(va), []
    assert [r["offset"] for r in rows] == list(REFS)
    for row in rows:
        k = row["offset"]
        kind, name, expected = REFS[k]
        assert (row["kind"], row["width"], row["addend"]) == (kind, 4, -4)
        dst = pc(body, va, k)
        if va == VA:
            assert dst == expected
        item = dict(offset=k, destination=dst, name=name)
        if kind == 2:
            assert im.read(dst, 4) == b"Time"
        else:
            assert name in row["symbol"]
            if kind == 9:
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


def symbols(im, name):
    return [s for s in im.elf.get_section_by_name(".symtab").iter_symbols()
            if name in s.name and s["st_size"]]


def candidate(folder, im):
    sym, = [s for s in symbols(im, "serialize_newtype_struct")
            if "ContentSerializer" in s.name and s["st_size"] == 279]
    section = ".text." + sym.name
    obj, = [arms.ELFFile(arms.BytesIO(p.read_bytes())) for p in folder.glob("*.rcgu.o")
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


def format_path(im, collect, target):
    body = im.body(collect)
    assert len(body) == 382
    # The table reference moves by three bytes in the build.
    k = 68 if target else 65
    table = pc(body, collect, k)
    assert im.read(table + 8, 16) == arms.struct.pack("<QQ", 24, 8)
    slots = [im.relative[table+i] for i in (0, 24, 32, 40)]
    for k in (90, 142):
        assert body[k-2:k].hex() == "ff15"
        slots.append(im.relative[pc(body, collect, k)])
    if target:
        assert table == 0x6493700
        assert slots == [0x46ec7c0, 0x4592e40, 0x4592d30, 0x44dcd70, 0x1628bc0, 0x162a760]
    return dict(table=table, targets=slots)


def format_checks(folder, node, im, linked):
    left = format_path(node, 0x4641080, True)
    right = format_path(im, linked[0]["destination"], False)
    names = ("drop_in_place", "write_str", "write_char", "write_fmt", "NaiveDate", "NaiveTime")
    rows, refs = [], []
    for va, addr, name in zip(left["targets"], right["targets"], names, strict=True):
        sym, = [s for s in symbols(im, name) if s["st_value"] == addr]
        rows.append(dict(symbol=sym.name))
        refs.append(dict(target=hex(va), helper=name, compiled_length=len(im.body(addr))))
    checks = arms.helper_checks(folder, "nested", node, refs, rows)
    for va, addr, row in zip(left["targets"], right["targets"], rows, strict=True):
        h = checks[row["symbol"]]
        assert h["non_reloc_diffs"] == []
        assert compare(im.body(addr), node.body(va), h["relocations"])["relocation_qualified"]
    return dict(node=left, linked=right, symbols=[r["symbol"] for r in rows], checks=checks)


def rebuild(node, folder):
    im = Image(folder / "nested/csigner")
    single = Image(folder / "single/csigner")
    start, symbol, raw, rows = candidate(folder / "nested", im)
    target = node.body(VA)
    assert len(target) == len(raw) == len(im.body(start)) == 279
    assert compare(im.body(start), target, rows)["relocation_qualified"]
    arm, = symbols(im, "CSignerAction")
    control, = symbols(single, "CSignerAction")
    assert (arm["st_size"], control["st_size"]) == (771, 547)
    assert [s["st_size"] for s in symbols(single, "serialize_newtype_struct")
            if "ContentSerializer" in s.name] == [295]
    addr = arm["st_value"]
    calls = [site(im, addr, addr+i, start) for i, b in enumerate(im.body(addr))
             if b == 0xe8 and i+5 <= arm["st_size"] and pc(im.body(addr), addr, i+1) == start]
    assert len(calls) == 1
    refs, linked = references(node, VA, rows), references(im, start, rows)
    helpers = {}
    for ref, src, row in zip(refs, linked, rows, strict=True):
        if ref["offset"] not in (36, 211, 242, 250):
            continue
        a = ref.get("through_slot", ref["destination"])
        b = src.get("through_slot", src["destination"])
        info = dict(target=hex(a), helper=ref["name"], compiled_length=src["length"])
        h, = arms.helper_checks(folder, "nested", node, [info], [row]).values()
        assert h["compiled_length"] == h["target_length"]
        h["linked_diffs"] = compare(im.body(b), node.body(a), h["relocations"])["non_relocation_difference_offsets"]
        assert h["non_reloc_diffs"] == h["linked_diffs"]
        helpers[hex(a)] = h
    record = dict(start=VA, end=VA+len(raw), symbol=symbol, source_offset=0,
                  source_body_sha256=digest(raw), target_body_sha256=digest(target),
                  relocations=rows, comparison=compare(raw, target, rows),
                  unwind=unwind(node, VA), compiled_unwind=unwind(im, start),
                  callers=callers(node), compiled_caller=calls[0], bindings=refs, linked=linked,
                  formatting=format_checks(folder, node, im, linked),
                  helpers=helpers, control=dict(single_arm_bytes=control["st_size"],
                      single_arm_sha256=digest(single.body(control["st_value"])),
                      nested_arm_sha256=digest(im.body(addr)), single_newtype_sizes=[295]))
    return raw, dict(target_sha256=SHA, records=[record])


def verify(node, blob, doc):
    r, = doc["records"]
    target, rows = node.body(VA), r["relocations"]
    assert doc["target_sha256"] == SHA and len(blob) == len(target) == 279
    assert r["start"] == VA and r["end"] == VA+279 and r["source_offset"] == 0
    assert r["target_body_sha256"] == digest(target) and r["source_body_sha256"] == digest(blob)
    assert references(node, VA, rows) == r["bindings"] and callers(node) == r["callers"]
    assert unwind(node, VA) == r["unwind"]
    check_unwind(r["unwind"], r["compiled_unwind"])
    m = compare(blob, target, rows)
    assert m == r["comparison"] and m["relocation_qualified"]
    print(hex(VA), m["raw_equal_bytes"], "of 279 raw,", m["equal_non_relocation_bytes"],
          "of 235 outside RELA, CFI and 44-byte LSDA equal")
    print("Time callers", [hex(v["site"]) for v in r["callers"]["sites"]])
    fmt = r["formatting"]
    assert format_path(node, 0x4641080, True) == fmt["node"]
    for va, symbol in zip(fmt["node"]["targets"], fmt["symbols"], strict=True):
        h = fmt["checks"][symbol]
        assert h["target_sha256"] == digest(node.body(va)) and h["non_reloc_diffs"] == []
        print("Formatting helper", hex(va), h["target_length"], "equal outside RELA")
    print("single control", r["control"])
    for addr, h in r["helpers"].items():
        assert h["target_sha256"] == digest(node.body(int(addr, 16)))
        print(addr, h["target_length"], "differences outside RELA", h["non_reloc_diffs"])
    assert target[40:45].hex() == "803b1c0f84" and pc(target, VA, 45) == VA+186
    for k in (49, 125):
        assert target[k:k+5].hex() == "bf40000000"
    assert target[63:65].hex() == "0f84" and pc(target, VA, 65) == VA+199
    assert target[139:141].hex() == "744c" and 141+0x4c == 217
    for k in (99, 171):
        assert target[k:k+3].hex() == "c60313"
    mask = {k+i: k for k in REFS for i in range(4)}
    for i in range(len(blob)):
        bad = bytearray(blob)
        bad[i] ^= 1
        assert compare(bad, target, rows)["relocation_qualified"] == (i in mask)
        if i in mask:
            k = mask[i]
            corrupted = bytearray(target)
            corrupted[i] ^= 1
            assert pc(corrupted, VA, k) != REFS[k][2]
    for cut in (blob[:-1], blob + b"\0"):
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
        windows.append(dict(id=WINDOW_PREFIX + "%x" % va, label="CSigner jail_until nested Time, ContentSerializer::serialize_newtype_struct",
            target="node115", component="action-wire", dependency="vendored-crates", start=va, end=r["end"],
            target_body_sha256=r["target_body_sha256"], evidence=evidence,
            source=dict(path=source, encoding="binary", offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
            source_kind="vendored serde 1.0.229 rebuild, rustc 1.95.0 ThinLTO",
            boundary_basis="Complete node #115 .text FDE and equal symbol extent, CFI and LSDA equal. Called from CSignerAction at 0x46da768. Placement and helper differences in census.",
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
