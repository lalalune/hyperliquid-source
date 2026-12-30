"""RE-005 #3912. Check both ValidatorL1Vote MessagePack tuple helpers statically."""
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

WINDOW_PREFIX = "node115-aw-validator-vote-tuple-"
# Extent, outer dispatcher, call instruction and payload FDE.
SPECS = {
    0x471c8e0: (554, 0x36b1600, 0x36b301a, 0x46d0470),
    0x471cd40: (570, 0x36b3f80, 0x36b599a, 0x46cde00),
}
# Four-byte operand positions, relocation types, symbols and node destinations.
REFS = {
    0x471c8e0: {
        54: (4, "write_map_len", 0x3d4f6d0),
        121: (4, "serialize_entry", 0x41b1ac0),
        154: (4, "write_str", 0x41c6110),
        243: (4, "write_str", 0x41c6610),
        337: (9, "_rjem_malloc", 0x64df480),
        440: (9, "_rjem_sdallocx", 0x64df4a0),
        471: (9, "handle_error", 0x64df498),
        480: (2, "location", 0x6481ff8),
        486: (9, "panic_const_add_overflow", 0x64df520),
        542: (9, "_rjem_sdallocx", 0x64df4a0),
        550: (4, "_Unwind_Resume", 0x63f0a50),
    },
    0x471cd40: {
        116: (4, "serialize_entry", 0x41b54b0),
        149: (4, "write_str", 0x41c6610),
        213: (4, "write_str", 0x41c6610),
        307: (9, "_rjem_malloc", 0x64df480),
        414: (9, "_rjem_sdallocx", 0x64df4a0),
        458: (4, "do_reserve_and_handle", 0x43bd910),
        487: (9, "handle_error", 0x64df498),
        496: (2, "location", 0x6481ff8),
        502: (9, "panic_const_add_overflow", 0x64df520),
        558: (9, "_rjem_sdallocx", 0x64df4a0),
        566: (4, "_Unwind_Resume", 0x63f0a50),
    },
}


def callers(node, va):
    size, dispatcher, site, arm = SPECS[va]
    assert dispatcher <= site-101 and site+5 <= node.frames[dispatcher]["end"]
    block = node.read(site-101, 106)
    assert block[:4].hex() == "4883c608" and block[101] == 0xe8
    assert pc(block, site-101, 102) == arm
    for i, text in enumerate((b"Action", b"ValidatorL1Vote", b"type", b"validatorL1Vote")):
        k = 7 + 21*i
        assert block[k-3:k].hex() == "488d05"
        assert node.read(pc(block, site-101, k), len(text)) == text
        assert int.from_bytes(block[k+14:k+18], "little") == len(text)
    calls = tuple_sites(node, arm, va, False)
    assert [r["tag"] for r in calls] == list("GCPQ")
    return dict(dispatcher=node.frames[dispatcher], site=site, block=block.hex(),
                arm=node.frames[arm], calls=calls)


def tuple_sites(im, arm, dst, compiled):
    body, calls = im.body(arm), []
    for off, opcode in enumerate(body[:-4]):
        if opcode != 0xe8 or pc(body, arm, off+1) != dst:
            continue
        start = arm + off - (23 if compiled else 21)
        block = im.read(start, arm + off + 5 - start)
        if compiled:
            assert block[:3].hex() == "488d15" and block[-10:-5].hex() == "b901000000"
        else:
            assert block[:3].hex() == "488d05" and block[7:-5].hex() == "4889e7b9010000004889d64889c2"
        key = pc(block, start, 3)
        calls.append(dict(site=arm+off, block=block.hex(), literal=key, tag=im.read(key, 1).decode()))
    assert sorted(r["tag"] for r in calls) == list("CGPQ")
    return calls


def unwind(im, va):
    frame = im.frames[va]
    def record(addr):
        return im.read(addr, 4 + int.from_bytes(im.read(addr, 4), "little"))
    c, f = frame["cie"], frame["fde"]
    cie, fde = record(c), record(f)
    assert cie[9:14] == b"zPLR\0" and cie[18] == 0x9b and cie[23:25] == b"\x1b\x1b"
    slot = pc(cie, c, 19) - 4
    personality = im.relative[slot]
    assert int.from_bytes(fde[12:16], "little") == len(im.body(va)) and fde[16] == 4
    assert pc(fde, f, 17) - 4 == frame["lsda"]
    assert pc(fde, f, 8) - 4 == va
    header = im.read(frame["lsda"], 4)
    assert header[:3].hex() == "ffff01" and header[3] in (27, 28)
    lsda = im.read(frame["lsda"], 4 + header[3])
    return dict(cie=cie.hex(), fde=fde.hex(), lsda=lsda.hex(), frame=frame,
                personality_slot=slot, personality=personality,
                personality_size=len(im.body(personality)), personality_sha256=digest(im.body(personality)))


def check_unwind(left, right):
    for key, skip in (("cie", set(range(19, 23))), ("fde", set(range(4, 12)) | set(range(17, 21))),
                      ("lsda", set())):
        a, b = (bytes.fromhex(x[key]) for x in (left, right))
        assert len(a) == len(b) and all(a[i] == v for i, v in enumerate(b) if i not in skip)
    assert left["personality_size"] == right["personality_size"] == 1439


def references(im, va, rows, target):
    refs = REFS[target]
    body, out = im.body(va), []
    assert [r["offset"] for r in rows] == list(refs)
    for row in rows:
        k = row["offset"]
        kind, name, expected = refs[k]
        assert (row["kind"], row["width"], row["addend"]) == (kind, 4, -4)
        dst = pc(body, va, k)
        if va == target:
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


def candidate(folder, im, size):
    sym, = [s for s in symbols(im, "serialize_tuple_variant")
            if "TaggedSerializer" in s.name and s["st_size"] == size]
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
    im = Image(folder / "6/tagged_arm_rmp")
    control = Image(folder / "7/tagged_arm_rmp")
    records, blob = [], bytearray()
    for va, (size, _, _, _) in SPECS.items():
        start, symbol, raw, rows = candidate(folder / "6", im, size)
        target = node.body(va)
        assert len(target) == len(raw) == len(im.body(start)) == size
        assert compare(im.body(start), target, rows)["relocation_qualified"]
        bad, = [s for s in symbols(control, "serialize_tuple_variant")
                if "TaggedSerializer" in s.name and s["st_size"] == size-5]
        negative = control.body(bad["st_value"])
        assert len(negative) == size-5
        label = "5owned" if size == 570 else "..Action$GT$9serialize"
        caller, = symbols(im, label)
        sites = tuple_sites(im, caller["st_value"], start, True)
        refs, linked = references(node, va, rows, va), references(im, start, rows, va)
        for table in (refs, linked):
            strings = [r["destination"] for r in table if r["name"] == "write_str"]
            assert len(strings) == 2 and (strings[0] == strings[1]) == (size == 570)
        helpers = {}
        for ref, src, row in zip(refs, linked, rows, strict=True):
            if ref["name"] in ("location", "_Unwind_Resume", "_rjem_sdallocx", "_rjem_malloc"):
                continue
            a = ref.get("through_slot", ref["destination"])
            b = src.get("through_slot", src["destination"])
            info = dict(target=hex(a), helper=ref["name"], compiled_length=src["length"])
            h, = arms.helper_checks(folder, "6", node, [info], [row]).values()
            if h["target_length"] == h["compiled_length"]:
                assert compare(im.body(b), node.body(a), h["relocations"])["non_relocation_difference_offsets"] == h["non_reloc_diffs"]
            helpers[hex(a)] = h
        records.append(dict(start=va, end=va+size, symbol=symbol, source_offset=len(blob),
            source_body_sha256=digest(raw), target_body_sha256=digest(target),
            relocations=rows, comparison=compare(raw, target, rows),
            unwind=unwind(node, va), compiled_unwind=unwind(im, start),
            callers=callers(node, va), compiled_calls=sites, bindings=refs, linked=linked,
            helpers=helpers, control=dict(units=7, length=len(negative), sha256=digest(negative))))
        blob.extend(raw)
    return bytes(blob), dict(target_sha256=SHA, records=records)


def verify(node, blob, doc):
    assert doc["target_sha256"] == SHA and len(blob) == 1124
    offset = 0
    for va, r in zip(SPECS, doc["records"], strict=True):
        size = SPECS[va][0]
        target, rows = node.body(va), r["relocations"]
        raw = blob[offset:offset+size]
        assert r["start"] == va and r["end"] == va+size and r["source_offset"] == offset
        offset += size
        assert r["target_body_sha256"] == digest(target) and r["source_body_sha256"] == digest(raw)
        assert references(node, va, rows, va) == r["bindings"] and callers(node, va) == r["callers"]
        assert unwind(node, va) == r["unwind"]
        check_unwind(r["unwind"], r["compiled_unwind"])
        m = compare(raw, target, rows)
        assert m == r["comparison"] and m["relocation_qualified"]
        print(hex(va), m["raw_equal_bytes"], "of", size, "raw,", m["equal_non_relocation_bytes"],
              "of", size-44, "outside RELA, CFI and", len(r["unwind"]["lsda"])//2, "LSDA bytes equal")
        print("Calls", [hex(c["site"]) for c in r["callers"]["calls"]], "control", r["control"])
        for addr, h in r["helpers"].items():
            assert h["target_sha256"] == digest(node.body(int(addr, 16)))
            print(addr, "target", h["target_length"], "compiled", h["compiled_length"],
                  "differences", h.get("non_reloc_diffs", "extent mismatch"))
        assert r["control"]["length"] == size-5
        if size == 570:
            assert target[31:37].hex() == "493904240f84" and pc(target, va, 37) == va+432
            assert target[56:60].hex() == "c6040182"
            assert target[314:316].hex() == "0f84" and pc(target, va, 316) == va+475
            check, allocation, overflow = 231, 300, 493
        else:
            assert target[48:53].hex() == "ba02000000"
            assert target[63:69].hex() == "4883f8027564"
            assert target[344:346].hex() == "7471"
            check, allocation, overflow = 261, 330, 477
        assert target[check:check+5].hex() == "83f8ff0f84"
        assert pc(target, va, check+5) == va+overflow
        assert target[allocation:allocation+5].hex() == "bf80000000"
        assert bytes.fromhex("48c703020000004889430848c7431000000000") in target
        mask = {k+i: k for k in REFS[va] for i in range(4)}
        for i in range(size):
            bad = bytearray(raw)
            bad[i] ^= 1
            assert compare(bad, target, rows)["relocation_qualified"] == (i in mask)
            if i in mask:
                k = mask[i]
                corrupted = bytearray(target)
                corrupted[i] ^= 1
                assert pc(corrupted, va, k) != REFS[va][k][2]
        for cut in (raw[:-1], raw + b"\0"):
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
        windows.append(dict(id=WINDOW_PREFIX + "%x" % va, label="ValidatorL1Vote MessagePack, TaggedSerializer::serialize_tuple_variant",
            target="node115", component="action-wire", dependency="vendored-crates", start=va, end=r["end"],
            target_body_sha256=r["target_body_sha256"], evidence=evidence,
            source=dict(path=source, encoding="binary", offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
            source_kind="vendored serde 1.0.229 rebuild, rustc 1.95.0 ThinLTO",
            boundary_basis="Complete node #115 .text FDE and equal symbol extent, CFI and LSDA equal. Four ValidatorL1VoteAction sites per writer. Placement and helper differences in census.",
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
