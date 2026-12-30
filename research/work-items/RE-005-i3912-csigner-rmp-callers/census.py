"""RE-005 #3912. Independently build and compare the two CSignerAction MessagePack writers."""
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

WINDOW_PREFIX = "node115-aw-csigner-rmp-"
# Dispatcher FDE, dispatcher call and the three serializer-specific destinations.
SPECS = {
    0x46da060: ("owned", 0x36b3f80, 0x36b5037, 0x471c290, 0x471d460, 0x467ea80),
    0x46da980: ("named", 0x36b1600, 0x36b26b7, 0x471c3f0, 0x471cf80, 0x467e6c0),
}
LITERALS = {42: "jailSelf", 59: "unjailSelf", 127: "voteJail", 292: "Address",
            425: "CSigner", 555: "signer", 695: "Time", 839: "jail_until"}
CALLS = {
    307: (4, "serialize_newtype_struct", 0x459eb40),
    360: (9, "_rjem_malloc", 0x64df480),
    601: (9, "grow_one", 0x64e5f98),
    713: (4, "serialize_newtype_struct", 0x45a08d0),
    778: (4, "drop_in_place", 0x46ebb20),
    890: (9, "grow_one", 0x64e5f98),
    1091: (9, "handle_alloc_error", 0x64df490),
    1162: (4, "drop_in_place", 0x46ebb20),
    1170: (4, "_Unwind_Resume", 0x63f0a50),
    **{i: (4, "drop_in_place", 0x46ecd10) for i in (1104, 1123, 1149)},
    **{i: (9, "panic_in_cleanup", 0x64df4c0) for i in (1112, 1131, 1176, 1182)},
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
    assert fde[12:17].hex() == "a204000004"
    assert pc(fde, f, 17) - 4 == frame["lsda"]
    assert pc(fde, f, 8) - 4 == va
    lsda = im.read(frame["lsda"], 84)
    # Omitted LPStart, indirect type encoding, ULEB128 call-site table of 76 bytes.
    assert lsda[:5].hex() == "ff9b51014c"
    return dict(cie=cie.hex(), fde=fde.hex(), lsda=lsda.hex(), frame=frame,
                personality_slot=slot, personality=personality,
                personality_size=len(im.body(personality)), personality_sha256=digest(im.body(personality)))


def check_unwind(left, right):
    for key, skip in (("cie", set(range(19, 23))), ("fde", set(range(4, 12)) | set(range(17, 21))),
                      ("lsda", set())):
        a, b = (bytes.fromhex(x[key]) for x in (left, right))
        assert len(a) == len(b) and all(a[i] == v for i, v in enumerate(b) if i not in skip)
    assert left["personality_size"] == right["personality_size"] == 1439


def dispatch(node, va):
    mode, fde, site, _, _, _ = SPECS[va]
    block = node.read(site-101, 106)
    assert fde <= site-101 and site+5 <= node.frames[fde]["end"]
    assert block[101] == 0xe8 and pc(block, site-101, 102) == va
    for i, word in enumerate((b"Action", b"CSigner", b"type", b"CSignerAction")):
        k = 7 + 21*i
        assert node.read(pc(block, site-101, k), len(word)) == word
        assert int.from_bytes(block[k+14:k+18], "little") == len(word)
    return dict(mode=mode, frame=fde, site=site, block=block.hex())


def references(im, va, rows, target):
    body, out = im.body(va), []
    unit, structure, end = SPECS[target][3:]
    refs = dict(CALLS)
    refs.update({70: (4, "serialize_unit_variant", unit),
                 140: (4, "serialize_struct_variant", structure),
                 1070: (4, "3end", end)})
    refs.update({k: (2, lit, None) for k, lit in LITERALS.items()})
    assert [r["offset"] for r in rows] == sorted(refs)
    for row in rows:
        k = row["offset"]
        kind, name, expected = refs[k]
        assert (row["kind"], row["width"], row["addend"]) == (kind, 4, -4)
        dst = pc(body, va, k)
        item = dict(offset=k, destination=dst, name=name)
        if kind == 2:
            assert im.read(dst, len(name)) == name.encode()
            item.update(literal=name)
        else:
            if va == target:
                assert dst == expected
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
    sym, = [s for s in symbols(im, "CSignerAction")
            if s["st_size"] == 1186]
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
    control = Image(folder / "control/tagged_arm_rmp")
    bad, = symbols(control, "CSignerAction")
    assert bad["st_size"] == len(control.body(bad["st_value"])) == 1220
    blob, records = bytearray(), []
    for va, (mode, *_) in SPECS.items():
        im = Image(folder / mode / "tagged_arm_rmp")
        start, symbol, raw, rows = candidate(folder / mode, im)
        target = node.body(va)
        assert len(target) == len(raw) == len(im.body(start)) == 1186
        assert compare(im.body(start), target, rows)["relocation_qualified"]
        refs = references(node, va, rows, va)
        linked = references(im, start, rows, va)
        helpers, rels = [], []
        for ref, src, row in zip(refs, linked, rows, strict=True):
            if "length" not in ref or ref["name"] == "_rjem_malloc":
                continue
            dst = ref.get("through_slot", ref["destination"])
            helpers.append(dict(helper=ref["name"], target=hex(dst), compiled_length=src["length"]))
            rels.append(row)
        checks = arms.helper_checks(folder, mode, node, helpers, rels)
        records.append(dict(start=va, end=va+len(raw), mode=mode, symbol=symbol, source_offset=len(blob),
            source_body_sha256=digest(raw), target_body_sha256=digest(target), relocations=rows,
            comparison=compare(raw, target, rows), unwind=unwind(node, va),
            compiled_unwind=unwind(im, start), dispatch=dispatch(node, va), bindings=refs,
            linked=linked, helpers=checks))
        blob.extend(raw)
    return bytes(blob), dict(target_sha256=SHA, records=records,
        control=dict(threshold=180, length=bad["st_size"], sha256=digest(control.body(bad["st_value"]))))


def verify(node, blob, doc):
    assert doc["target_sha256"] == SHA and len(blob) == 2372 and doc["control"]["length"] == 1220
    assert [r["start"] for r in doc["records"]] == list(SPECS)
    print("Threshold control", doc["control"])
    for i, r in enumerate(doc["records"]):
        va, rows = r["start"], r["relocations"]
        raw, target = blob[i*1186:(i+1)*1186], node.body(va)
        assert r["source_offset"] == i*1186 and r["end"] == va+1186
        assert r["target_body_sha256"] == digest(target) and r["source_body_sha256"] == digest(raw)
        assert references(node, va, rows, va) == r["bindings"] and dispatch(node, va) == r["dispatch"]
        assert unwind(node, va) == r["unwind"]
        check_unwind(r["unwind"], r["compiled_unwind"])
        m = compare(raw, target, rows)
        assert m == r["comparison"] and m["relocation_qualified"]
        print(hex(va), r["mode"], m["raw_equal_bytes"], "of 1186 raw,",
              m["equal_non_relocation_bytes"], "of 1078 outside RELA, CFI and 84-byte LSDA equal")
        for h in r["helpers"].values():
            addr = h["target"]
            assert h["target_sha256"] == digest(node.body(int(addr, 16)))
            print(addr, "target", h["target_length"], "compiled", h["compiled_length"],
                  "differences", h.get("non_reloc_diffs", "extent mismatch"))
        assert target[19:31].hex() == "0fb60685c0741683f801753f"
        assert target[105:124].hex().endswith("48c74424080200000048c7042408000000")
        mask = {k+j: k for k in (row["offset"] for row in rows) for j in range(4)}
        for j in range(len(raw)):
            bad = bytearray(target)
            bad[j] ^= 1
            assert compare(raw, bad, rows)["relocation_qualified"] == (j in mask)
            if j in mask:
                k = mask[j]
                assert pc(bad, va, k) != pc(target, va, k)
        for cut in (raw[:-1], raw + b"\0"):
            try:
                compare(cut, target, rows)
            except ValueError:
                continue
            raise AssertionError("accepted wrong size")
    a, b = doc["records"]
    different = [x["offset"] for x, y in zip(a["bindings"], b["bindings"], strict=True)
                 if x["destination"] != y["destination"]]
    assert different == [70, 140, 1070] and blob[:1186] == blob[1186:]
    assert a["symbol"] != b["symbol"] and a["target_body_sha256"] != b["target_body_sha256"]
    print("Distinct node call targets at", different, "with equal unlinked text.")
    print("One bit per byte tested. Masked mutations change resolved operands. Both length controls rejected.")


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    source, evidence = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, r in enumerate(records):
        va = r["start"]
        windows.append(dict(id=WINDOW_PREFIX + "%x" % va, label="Tagged CSignerAction MessagePack " + r["mode"],
            target="node115", component="action-wire", start=va, end=r["end"],
            target_body_sha256=r["target_body_sha256"], evidence=evidence,
            source=dict(path=source, encoding="binary", offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
            source_kind="first-party clean-room rebuild, rustc 1.95.0 ThinLTO",
            boundary_basis="Complete node #115 .text FDE and equal symbol extent, CFI and LSDA equal. Dispatcher and distinct unit, struct and end calls checked. Placement and helper differences in census.",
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
