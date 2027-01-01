"""#115 perpDeploy.insertMarginTable buffered table serializers."""
import argparse
import struct
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def packet(name):
    path = HERE.with_name("RE-005-i3912-" + name) / "census.py"
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


tier = packet("margin-tier-sequence")
Image, SHA, digest, compare, pc = tier.Image, tier.SHA, tier.digest, tier.compare, tier.pc
words = tier.words
WINDOW_PREFIX = "node115-aw-raw-margin-table-"
RMP, JSON = 0x469c820, 0x469cca0
# Offset, relocation type, literal or symbol fragment and expected node VA.
REFS = {
    RMP: {
        29: (9, "_rjem_malloc", 0x64df480),
        80: (2, "RawMarginTable", 0x7db2f7),
        107: (2, "UnvalidatedCollection", 0x7d39d4),
        123: (4, "String", 0x45a2dd0),
        185: (9, "_rjem_malloc", 0x64df480),
        239: (2, "UnvalidatedString", 0x7d3b2d),
        350: (2, "description", 0x7da3bd),
        459: (2, "UnvalidatedCollection", 0x7d39d4),
        475: (4, "Tiers", 0x45a25c0),
        547: (9, "_rjem_malloc", 0x64df480),
        601: (2, "UnvalidatedVec", 0x7d3b4c),
        726: (2, "marginTiers", 0x7db305),
        910: (4, "drop_in_place", 0x3d90d10),
        947: (9, "_rjem_sdallocx", 0x64df4a0),
        963: (9, "handle_alloc_error", 0x64df490),
        981: (9, "handle_alloc_error", 0x64df490),
        999: (9, "handle_error", 0x64df498),
        1037: (4, "drop_in_place", 0x3d90d10),
        1058: (9, "_rjem_sdallocx", 0x64df4a0),
        1066: (4, "_Unwind_Resume", 0x63f0a50),
        1072: (9, "panic_in_cleanup", 0x64df4c0),
        1083: (4, "drop_in_place", 0x46ecd10),
        1091: (9, "panic_in_cleanup", 0x64df4c0),
        1102: (4, "drop_in_place", 0x46ecd10),
        1115: (4, "drop_in_place", 0x46ef1c0),
        1123: (4, "_Unwind_Resume", 0x63f0a50),
        1129: (9, "panic_in_cleanup", 0x64df4c0),
        1135: (9, "panic_in_cleanup", 0x64df4c0),
    },
    JSON: {
        29: (9, "_rjem_malloc", 0x64df480),
        80: (2, "RawMarginTable", 0x7db2f7),
        107: (2, "UnvalidatedCollection", 0x7d39d4),
        123: (4, "String", 0x45a2dd0),
        153: (9, "_rjem_malloc", 0x64df480),
        207: (2, "UnvalidatedString", 0x7d3b2d),
        318: (2, "description", 0x7da3bd),
        421: (2, "UnvalidatedCollection", 0x7d39d4),
        437: (4, "Tiers", 0x459f900),
        494: (4, "drop_in_place", 0x3d90d10),
        531: (9, "_rjem_sdallocx", 0x64df4a0),
        542: (9, "_rjem_malloc", 0x64df480),
        596: (2, "UnvalidatedVec", 0x7d3b4c),
        707: (2, "marginTiers", 0x7db305),
        876: (9, "handle_alloc_error", 0x64df490),
        894: (9, "handle_alloc_error", 0x64df490),
        912: (9, "handle_error", 0x64df498),
        941: (4, "drop_in_place", 0x3d90d10),
        962: (9, "_rjem_sdallocx", 0x64df4a0),
        970: (4, "_Unwind_Resume", 0x63f0a50),
        976: (9, "panic_in_cleanup", 0x64df4c0),
        987: (4, "drop_in_place", 0x46ecd10),
        995: (9, "panic_in_cleanup", 0x64df4c0),
        1006: (4, "drop_in_place", 0x46ecd10),
        1019: (4, "drop_in_place", 0x46ef1c0),
        1027: (4, "_Unwind_Resume", 0x63f0a50),
        1033: (9, "panic_in_cleanup", 0x64df4c0),
        1039: (9, "panic_in_cleanup", 0x64df4c0),
    },
}


def callers(node):
    result = tier.callers(node)

    def span(start, lo, hi):
        assert start <= lo < hi <= node.frames[start]["end"]
        result.append(dict(frame=node.frames[start], site=lo, code=node.read(lo, hi-lo).hex()))

    def call(addr, dst):
        data = node.read(addr, 5)
        assert data[0] == 232 and pc(data, addr, 1) == dst

    def literal(addr, op, value):
        data = node.read(addr, 7)
        assert data[:3].hex() == op and node.read(pc(data, addr, 3), len(value)) == value

    for root, entry, payload, serializer in [
            (0x36b1600, 0x36b3e67, 0x36a77e0, 0x471cf80),
            (0x36b3f80, 0x36b67e7, 0x36a9460, 0x471d460)]:
        literal(entry, "488d05", b"perpDeploy")
        call(entry+34, payload)
        span(root, entry, entry+39)
        variant = payload + 0x38e
        literal(variant, "4c8d0d", b"insertMarginTable")
        assert node.read(variant+18, 10).hex() == "41b8040000006a026a11"
        call(variant+28, serializer)
        span(payload, variant, variant+33)
        field = payload + 0x458
        assert node.read(field-27, 4).hex() == "4983c620"
        literal(field-23, "488d15", b"marginTable")
        assert node.read(field-8, 8).hex() == "b90b0000004d89f0"
        call(field, 0x467a890)
        span(payload, field-27, field+5)
    assert node.read(0x467a8af, 3).hex() == "4c89c6"
    call(0x467a8b2, RMP)
    span(0x467a890, 0x467a890, 0x467a8b7)
    text = node.elf.get_section_by_name(".text")
    base, code = text["sh_addr"], text.data()
    sites, i = [], -1
    while (i := code.find(b"\xe8", i+1, len(code)-4)) != -1:
        if base+i+5+struct.unpack_from("<i", code, i+1)[0] in REFS:
            sites.append(base+i)
    assert sites == [0x467a8b2, 0x467dd0d]
    return result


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
    # Include the empty filter at TType, beyond the negative action.
    head = im.read(frame["lsda"], 5)
    assert head.hex() == "ff9b45013f"
    base, count, offset, header = 3, 63, 69, 5
    lsda = im.read(frame["lsda"], base + offset + 1)
    assert lsda[header+count:header+count+2].hex() == "7f00" and lsda[-1] == 0
    return dict(cie=cie.hex(), fde=fde.hex(), lsda=lsda.hex(), frame=frame,
                personality_slot=slot, personality=personality,
                personality_size=len(im.body(personality)), personality_sha256=digest(im.body(personality)))


def references(im, va, rows, target):
    refs = REFS[target]
    body, out = im.body(va), []
    assert [r["offset"] for r in rows] == sorted(refs)
    for row in rows:
        k = row["offset"]
        kind, name, expected = refs[k]
        assert (row["kind"], row["width"], row["addend"]) == (kind, 4, -4)
        dst = pc(body, va, k)
        if va == target:
            assert dst == expected
        item = dict(offset=k, destination=dst, name=name)
        if kind == 2:
            assert im.read(dst, len(name)) == name.encode()
            item.update(literal=name)
        else:
            assert name in row["symbol"]
            if kind == 9:
                tail = (target, k) in ((RMP, 947), (JSON, 531))
                assert body[k-2:k].hex() == ("ff25" if tail else "ff15")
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


def candidate(folder, im, mode):
    needle = "RawMarginTable"
    sym, = [s for s in words.symbols(im, needle)
            if s["st_size"] > 1000 and
            ("buffer" in s.name if mode.endswith("_joint") else "ContentSerializer" in s.name)]
    section = ".text." + sym.name
    obj, = [words.arms.ELFFile(words.arms.BytesIO(p.read_bytes())) for p in folder.glob("*.rcgu.o")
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


def rebuild(node, folder, joint=False):
    records, data = [], b""
    for va, mode in [(RMP, "rmp"), (JSON, "json")]:
        if joint:
            mode += "_joint"
        im = Image(folder / mode / "tagged_arm_rmp")
        start, symbol, raw, rows = candidate(folder / mode, im, mode)
        target = node.body(va)
        assert len(im.body(start)) == len(raw) == len(target)
        assert compare(im.body(start), target, rows)["relocation_qualified"]
        refs = references(node, va, rows, va)
        linked = references(im, start, rows, va)
        uw, built = unwind(node, va), unwind(im, start)
        tier.check_unwind(uw, built)
        helpers = {}

        def measure(a, b, name, row):
            info = dict(target=hex(a), helper=name, compiled_length=len(im.body(b)))
            h, = words.arms.helper_checks(folder, mode, node, [info], [row]).values()
            if len(node.body(a)) == len(im.body(b)):
                diff = compare(im.body(b), node.body(a), h["relocations"])
                assert diff["non_relocation_difference_offsets"] == h["non_reloc_diffs"]
            if a == 0x46ecd10 and "non_reloc_diffs" in h:
                # Keep the mismatch. These are local calls without object relocations.
                sites = []
                for k in h["non_reloc_diffs"][::2]:
                    assert node.body(a)[k-2] == im.body(b)[k-2] == 0xe8
                    assert pc(node.body(a), a, k-1) == 0x3d90d10
                    assert pc(im.body(b), b, k-1) == b
                    sites.append(k-2)
                assert len(sites) == 15
                h["cross_copy_calls"] = sites
            helpers[hex(a)] = h

        for left, right, row in zip(refs, linked, rows, strict=True):
            if "length" not in left or left["name"].startswith("_rjem_"):
                continue
            a = left.get("through_slot", left["destination"])
            b = right.get("through_slot", right["destination"])
            if a in (0x45a2dd0, 0x45a25c0, 0x459f900):
                assert "serialize_newtype_struct" in row["symbol"]
            if hex(a) not in helpers:
                measure(a, b, left["name"], row)
        measure(uw["personality"], built["personality"], "personality", dict(symbol="rust_eh_personality"))
        if joint:
            records.append(dict(symbol=symbol, relocations=rows, linked=linked,
                                source_body_sha256=digest(raw), linked_body_sha256=digest(im.body(start)),
                                helpers=helpers, compiled_unwind=built))
            data += raw
            continue
        path = folder / (mode + "_push")
        control = Image(path / "tagged_arm_rmp")
        addr, _, other, rels = candidate(path, control, mode)
        assert len(other) == len(control.body(addr)) != len(raw)
        records.append(dict(start=va, end=va+len(raw), symbol=symbol, source_offset=len(data),
                            target_body_sha256=digest(target), source_body_sha256=digest(raw),
                            linked_body_sha256=digest(im.body(start)), comparison=compare(raw, target, rows),
                            relocations=rows, bindings=refs, linked=linked, helpers=helpers,
                            unwind=uw, compiled_unwind=built,
                            push_control=dict(body=other.hex(), sha256=digest(other), relocations=rels)))
        data += raw
    if joint:
        return data, records
    joint_data, joint_records = rebuild(node, folder, joint=True)
    assert joint_data == data
    for r, j in zip(records, joint_records, strict=True):
        r["joint"] = j
    return data, dict(target_sha256=SHA, records=records, callers=callers(node))


def verify(node, blob, doc):
    assert doc["target_sha256"] == SHA and len(blob) == 2182
    assert doc["callers"] == callers(node)
    print("perpDeploy insertMarginTable JSON and both RMP callers checked")
    for va, tier_field, box1, box2, success, error in [
            (RMP, 0x469c9e4, 0x469c8d2, 0x469ca3c, 0x469cb53, 0x469cb88),
            (JSON, 0x469ce3e, 0x469cd32, 0x469ceb7, 0x469cfdf, 0x469ce6e)]:
        assert node.read(va+16, 3).hex() == "4989f7"
        assert node.read(va+22, 5).hex() == "bfa0000000"
        assert node.read(va+114, 8).hex() == "ba150000004c89f9"
        assert node.read(tier_field, 4).hex() == "4983c718"
        assert node.read(tier_field+14, 8).hex() == "ba150000004c89f9"
        for call in (va+122, tier_field+22):
            assert node.read(call+5, 4).hex() == "803c241c"
        for box in (box1, box2):
            assert node.read(box, 5).hex() == "bf40000000"
            assert node.read(box+54, 4).hex() == "c6042413"
        assert node.read(success, 4).hex() == "41c6061a"
        assert node.read(error, 4).hex() == "41c6061c"
    expected = [(RMP, 1139, 0, 1281), (JSON, 1043, 1139, 1217)]
    for r, (va, size, offset, rejected) in zip(doc["records"], expected, strict=True):
        raw = blob[offset:offset+size]
        target, rows = node.body(va), r["relocations"]
        assert (r["start"], r["end"], r["source_offset"]) == (va, va+size, offset)
        assert "ContentSerializer" in r["symbol"] and "RawMarginTable" in r["symbol"]
        assert ("rmp_serde" if va == RMP else "serde_json") in r["symbol"]
        control = r["push_control"]
        other = bytes.fromhex(control["body"])
        assert len(other) == rejected and digest(other) == control["sha256"]
        assert sum("grow_one" in row["symbol"] for row in control["relocations"]) == 2
        assert all("grow_one" not in row["symbol"] for row in rows)
        print(hex(va), "push profile rejected", rejected, "vs", size)
        assert r["target_body_sha256"] == digest(target) and r["source_body_sha256"] == digest(raw)
        assert references(node, va, rows, va) == r["bindings"]
        assert unwind(node, va) == r["unwind"]
        tier.check_unwind(r["unwind"], r["compiled_unwind"])
        j = r["joint"]
        assert "RawMarginTable" in j["symbol"] and "buffer" in j["symbol"]
        assert j["source_body_sha256"] == digest(raw)
        assert references(node, va, j["relocations"], va) == r["bindings"]
        tier.check_unwind(r["unwind"], j["compiled_unwind"])
        tier_va = 0x45a25c0 if va == RMP else 0x459f900
        for callee in (tier_va, 0x45a2dd0):
            h = j["helpers"][hex(callee)]
            assert h["target_sha256"] == digest(node.body(callee))
            assert h["target_length"] == h["compiled_length"] == len(node.body(callee))
            assert h["non_reloc_diffs"] == []
            print("Joint profile", hex(va), "calls", hex(callee), h["compiled_length"], "bytes, equal outside RELA")
        m = compare(raw, target, rows)
        assert m == r["comparison"] and m["relocation_qualified"]
        print(hex(va), m["raw_equal_bytes"], "of", size, "raw,", m["equal_non_relocation_bytes"],
              "of", size-4*len(rows), "outside RELA, CFI and", len(r["unwind"]["lsda"])//2, "LSDA bytes equal")
        for addr, h in r["helpers"].items():
            assert h["target_sha256"] == digest(node.body(int(addr, 16)))
            print(addr, "target", h["target_length"], "compiled", h["compiled_length"],
                  "differences", h.get("non_reloc_diffs", "extent mismatch"))
        drop = r["helpers"]["0x46ecd10"]
        sites = drop["cross_copy_calls"]
        assert len(sites) == 15 and [k+i for k in sites for i in (2, 3)] == drop["non_reloc_diffs"]
        for k in sites:
            assert node.read(0x46ecd10+k, 1) == b"\xe8"
            assert pc(node.body(0x46ecd10), 0x46ecd10, k+1) == 0x3d90d10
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
        for cut in (raw[:-1], raw + b"\0", other):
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
        windows.append(dict(id=WINDOW_PREFIX + "%x" % va, label=("RawMarginTable RMP 0x" if va == RMP else "RawMarginTable JSON 0x") + format(va, "x"),
            target="node115", component="action-wire", start=va, end=r["end"],
            target_body_sha256=r["target_body_sha256"], evidence=evidence,
            source=dict(path=source, encoding="binary", offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
            source_kind="Independent Rust driver and serde 1.0.229, rustc 1.95.0 ThinLTO",
            boundary_basis="Complete node #115 .text FDE and equal symbol extent, CFI and LSDA equal. perpDeploy insertMarginTable sites in census. Placement and helper differences in census.",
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
