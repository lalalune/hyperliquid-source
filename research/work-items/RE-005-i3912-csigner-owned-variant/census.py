"""RE-005 #3912. Check the owned MessagePack struct variant in CSignerAction statically."""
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

WINDOW_PREFIX = "node115-aw-csigner-owned-variant-"
VA = 0x471d460
# Offsets of the four-byte object operands, not instruction starts.
REFS = {
    110: (4, "serialize_entry", 0x41b54b0),
    152: (4, "write_str", 0x41c6610),
    216: (4, "write_str", 0x41c6610),
    337: (9, "handle_error", 0x64df498),
    384: (9, "_rjem_sdallocx", 0x64df4a0),
    405: (9, "_rjem_malloc", 0x64df480),
    527: (4, "do_reserve_and_handle", 0x43bd910),
    546: (2, "location", 0x6481ff8),
    552: (9, "panic_const_add_overflow", 0x64df520),
    584: (9, "_rjem_sdallocx", 0x64df4a0),
    595: (4, "_Unwind_Resume", 0x63f0a50),
    616: (4, "_Unwind_Resume", 0x63f0a50),
    633: (9, "_rjem_sdallocx", 0x64df4a0),
    644: (4, "_Unwind_Resume", 0x63f0a50),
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
    assert fde[12:17].hex() == "8802000004"
    assert pc(fde, f, 17) - 4 == frame["lsda"]
    assert pc(fde, f, 8) - 4 == va
    lsda = im.read(frame["lsda"], 32)
    # Omitted LPStart and type table, 28-byte ULEB128 call-site table.
    assert lsda[:4].hex() == "ffff011c"
    return dict(cie=cie.hex(), fde=fde.hex(), lsda=lsda.hex(), frame=frame,
                personality_slot=slot, personality=personality,
                personality_size=len(im.body(personality)), personality_sha256=digest(im.body(personality)))


def check_unwind(left, right):
    for key, skip in (("cie", set(range(19, 23))), ("fde", set(range(4, 12)) | set(range(17, 21))),
                      ("lsda", set())):
        a, b = (bytes.fromhex(x[key]) for x in (left, right))
        assert len(a) == len(b) and all(a[i] == v for i, v in enumerate(b) if i not in skip)
    assert left["personality_size"] == right["personality_size"] == 1439


def site(im, arm, dest):
    body = im.body(arm)
    off, = [i for i, b in enumerate(body[:-4]) if b == 0xe8 and pc(body, arm, i+1) == dest]
    block = body[off-54:off+5]
    k = block.index(bytes.fromhex("4c8d0d")) + 3
    string = pc(block, arm+off-54, k)
    assert im.read(string, 8) == b"voteJail"
    assert bytes.fromhex("48c7042408000000") in block
    return dict(start=arm, length=len(body), site=arm+off, vote_jail=string, block=block.hex())


def callers(node):
    dispatch = 0x36b5037
    block = node.read(dispatch-101, 106)
    assert dispatch + 5 <= node.frames[0x36b3f80]["end"]
    assert block[101] == 0xe8 and pc(block, dispatch-101, 102) == 0x46da060
    for i, word in enumerate((b"Action", b"CSigner", b"type", b"CSignerAction")):
        k = 7 + 21*i
        assert node.read(pc(block, dispatch-101, k), len(word)) == word
        assert int.from_bytes(block[k+14:k+18], "little") == len(word)
    c = site(node, 0x46da060, VA)
    assert c["site"] == 0x46da0eb and c["length"] == 1186
    assert "48c744240802000000" in c["block"]
    # Equivalent dispatch labels in the adjacent writer do not imply equal destinations.
    other = site(node, 0x46da980, 0x471cf80)
    assert other["site"] == 0x46daa0b
    sibling = node.body(0x471cf80)
    assert pc(sibling, 0x471cf80, 155) == 0x41c6110
    assert pc(sibling, 0x471cf80, 244) == 0x41c6610
    return dict(dispatch=block.hex(), owned=c, other=other)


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
            length = int.from_bytes(im.read(dst+8, 8), "little")
            path = im.read(im.relative[dst], length)
            assert path.endswith(b"/src/encode.rs") and b"rmp-serde" in path
            assert im.read(dst+16, 8) == arms.struct.pack("<II", 525, 17)
            item.update(path_sha256=digest(path), length=length, line=525, column=17)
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
    sym, = [s for s in symbols(im, "serialize_struct_variant")
            if "TaggedSerializer" in s.name and s["st_size"] == 648]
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


def rebuild(node, folder):
    im = Image(folder / "8/tagged_arm_rmp")
    control = Image(folder / "2/tagged_arm_rmp")
    start, symbol, raw, rows = candidate(folder / "8", im)
    target = node.body(VA)
    assert len(target) == len(raw) == len(im.body(start)) == 648
    assert compare(im.body(start), target, rows)["relocation_qualified"]
    arm, = symbols(im, "CSignerAction")
    bad, = [s for s in symbols(control, "serialize_struct_variant") if "TaggedSerializer" in s.name]
    assert bad["st_size"] == len(control.body(bad["st_value"])) == 614
    compiled = site(im, arm["st_value"], start)
    refs, linked = references(node, VA, rows), references(im, start, rows)
    assert linked[1]["destination"] == linked[2]["destination"]
    assert rows[1]["symbol"] == rows[2]["symbol"]
    helpers = {}
    for ref, src, row in zip(refs, linked, rows, strict=True):
        if ref["offset"] not in (110, 152, 337, 527, 552):
            continue
        a = ref.get("through_slot", ref["destination"])
        b = src.get("through_slot", src["destination"])
        info = dict(target=hex(a), helper=ref["name"], compiled_length=src["length"])
        h, = arms.helper_checks(folder, "8", node, [info], [row]).values()
        if h["target_length"] == h["compiled_length"]:
            assert h["non_reloc_diffs"] == []
            assert compare(im.body(b), node.body(a), h["relocations"])["relocation_qualified"]
        helpers[hex(a)] = h
    record = dict(start=VA, end=VA+len(raw), symbol=symbol, source_offset=0,
                  source_body_sha256=digest(raw), target_body_sha256=digest(target),
                  relocations=rows, comparison=compare(raw, target, rows),
                  unwind=unwind(node, VA), compiled_unwind=unwind(im, start),
                  callers=callers(node), compiled_caller=compiled, bindings=refs, linked=linked,
                  helpers=helpers, control=dict(units=2, length=bad["st_size"],
                      sha256=digest(control.body(bad["st_value"]))))
    return raw, dict(target_sha256=SHA, records=[record])


def verify(node, blob, doc):
    r, = doc["records"]
    target, rows = node.body(VA), r["relocations"]
    assert doc["target_sha256"] == SHA and len(blob) == len(target) == 648
    assert r["start"] == VA and r["end"] == VA+648 and r["source_offset"] == 0
    assert r["target_body_sha256"] == digest(target) and r["source_body_sha256"] == digest(blob)
    assert references(node, VA, rows) == r["bindings"] and callers(node) == r["callers"]
    assert unwind(node, VA) == r["unwind"]
    check_unwind(r["unwind"], r["compiled_unwind"])
    m = compare(blob, target, rows)
    assert m == r["comparison"] and m["relocation_qualified"]
    print(hex(VA), m["raw_equal_bytes"], "of 648 raw,", m["equal_non_relocation_bytes"],
          "of 592 outside RELA, CFI and 32-byte LSDA equal")
    print("Caller", hex(r["callers"]["owned"]["site"]), "control", r["control"])
    for addr, h in r["helpers"].items():
        assert h["target_sha256"] == digest(node.body(int(addr, 16)))
        print(addr, "target", h["target_length"], "compiled", h["compiled_length"],
              "differences", h.get("non_reloc_diffs", "extent mismatch"))
    assert target[28:33].hex() == "4939070f84" and pc(target, VA, 33) == VA+501
    assert target[51:55].hex() == "c6040182"
    assert target[226:233].hex() == "8b44242083f8ff"
    assert target[233:235].hex() == "0f84" and pc(target, VA, 235) == VA+543
    assert target[307:318].hex() == "4889e848c1e004488d3480"
    limit = int.from_bytes(target[320:328], "little")
    assert limit * 80 <= 2**63-1 < (limit + 1)*80
    assert target[328:333].hex() == "4839c57639"
    assert target[390:395].hex() == "4885f6741f" and target[426:433].hex() == "b80800000031ed"
    assert target[501:517].hex() == "ba01000000b90100000041b801000000"
    assert r["control"]["length"] == 614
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
        windows.append(dict(id=WINDOW_PREFIX + "%x" % va, label="CSigner voteJail owned MessagePack, TaggedSerializer::serialize_struct_variant",
            target="node115", component="action-wire", dependency="vendored-crates", start=va, end=r["end"],
            target_body_sha256=r["target_body_sha256"], evidence=evidence,
            source=dict(path=source, encoding="binary", offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
            source_kind="vendored serde 1.0.229 rebuild, rustc 1.95.0 ThinLTO",
            boundary_basis="Complete node #115 .text FDE and equal symbol extent, CFI and LSDA equal. Called from CSignerAction at 0x46da0eb. Placement and helper differences in census.",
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
