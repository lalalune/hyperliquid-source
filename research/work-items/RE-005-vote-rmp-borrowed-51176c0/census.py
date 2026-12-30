"""RE-005 #3912. Check the borrowed MessagePack variant methods in ValidatorL1VoteAction statically."""
import argparse
import importlib.util
import json
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "arms", ROOT / "research/work-items/RE-005-i3912-tagged-order-arms/census.py")
arms = importlib.util.module_from_spec(spec)
spec.loader.exec_module(arms)
Image, SHA, digest, pc, compare = arms.Image, arms.SHA, arms.digest, arms.pc, arms.compare

import register_census_delta
from byte_progress import load_registry, require
from byte_windows_io import replace_windows

REL = 'research/work-items/RE-005-vote-rmp-borrowed-51176c0'
WINDOW_PREFIX = 'node115-aw-vote-rmp-borrowed-'
TUPLE, STRUCT = 0x51176c0, 0x51180b0
METHODS = {TUPLE: ("tuple", 822), STRUCT: ("struct", 809)}
# Operands are four-byte fields relative to each symbol's first instruction.
DESTINATIONS = [
    (4, "serialize_entry", 0x530fee0),
    (4, "write_str", 0x57cf860),
    (4, "write_str", 0x57cf5d0),
    (9, "handle_error", 0x64df498),
    (9, "_rjem_sdallocx", 0x64df4a0),
    (9, "_rjem_malloc", 0x64df480),
    (4, "finish_grow", 0x5963650),
    (4, "do_reserve_and_handle", 0x5963a10),
    (2, "location", 0x64a46c8),
    (9, "panic_const_add_overflow", 0x64df520),
    (9, "_rjem_sdallocx", 0x64df4a0),
    (4, "_Unwind_Resume", 0x63f0a50),
    (4, "_Unwind_Resume", 0x63f0a50),
    (9, "_rjem_sdallocx", 0x64df4a0),
    (4, "_Unwind_Resume", 0x63f0a50),
]
OFFSETS = {
    TUPLE: [126, 168, 235, 372, 428, 450, 520, 696, 717, 723, 756, 767, 788, 807, 818],
    STRUCT: [126, 168, 235, 358, 414, 438, 510, 685, 706, 712, 745, 756, 777, 794, 805],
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
    assert int.from_bytes(fde[12:16], "little") == len(im.body(va)) and fde[16] == 4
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
        if key == "fde" and len(b) != len(a):
            # Four DW_CFA_nop instructions after the shared program.
            assert len(b) == len(a)+4 and b[-4:] == bytes(4)
            assert int.from_bytes(b[:4], "little") == len(b)-4
            a, b = a[4:], b[4:-4]
            skip = {i-4 for i in skip}
        assert len(a) == len(b) and all(a[i] == v for i, v in enumerate(b) if i not in skip)
    assert left["personality_size"] == right["personality_size"] == 1439


def callers(node):
    dispatch = 0x4d85e1a
    block = node.read(dispatch-101, 106)
    assert 0x4d84400 <= dispatch-101 and dispatch+5 <= node.frames[0x4d84400]["end"]
    parent = 0x50cd9b0
    assert block[:4].hex() == "4883c608"
    assert block[101] == 0xe8 and pc(block, dispatch-101, 102) == parent
    for i, word in enumerate((b"Action", b"ValidatorL1Vote", b"type", b"validatorL1Vote")):
        k = 7 + 21*i
        assert block[k-3:k].hex() == "488d05"
        assert node.read(pc(block, dispatch-101, k), len(word)) == word
        assert int.from_bytes(block[k+14:k+18], "little") == len(word)
    body = node.body(parent)
    assert len(body) == 5208
    sites = [parent+i for i, b in enumerate(body[:-4]) if b == 0xe8
             and pc(body, parent, i+1) in (TUPLE, STRUCT)]
    assert sites == [0x50cdaf2, 0x50cdbc5, 0x50cdc90, 0x50cdd63, 0x50cde55]
    calls = {}
    for site, variant in zip(sites, "GCPQE", strict=True):
        raw = node.read(site-17, 22)
        name = pc(raw, site-17, 3)
        assert raw[:3].hex() == "4c8d0d" and node.read(name, 1) == variant.encode()
        fields, dest = (5, STRUCT) if variant == "E" else (2, TUPLE)
        assert raw[7:18] == bytes.fromhex("4889e74889d66a") + bytes([fields, 106, 1, 232])
        assert pc(raw, site-17, 18) == dest
        calls[variant] = dict(site=site, literal=name, target=dest, block=raw.hex())
    return dict(dispatch_site=dispatch, dispatch=block.hex(), parent=parent, calls=calls)


def references(im, va, rows, target):
    expected_refs = dict(zip(OFFSETS[target], DESTINATIONS, strict=True))
    body, out = im.body(va), []
    assert [r["offset"] for r in rows] == list(expected_refs)
    for row in rows:
        k = row["offset"]
        kind, name, expected = expected_refs[k]
        assert (row["kind"], row["width"], row["addend"]) == (kind, 4, -4)
        dst = pc(body, va, k)
        if va == target:
            assert dst == expected
        item = dict(offset=k, destination=dst, name=name)
        if kind == 2:
            length = int.from_bytes(im.read(dst+8, 8), "little")
            path = im.read(im.relative[dst], length)
            if va != target:
                assert path.endswith(b"/mod/rmps/src/encode.rs")
            else:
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


def candidate(folder, im, method, size):
    sym, = [s for s in symbols(im, f"serialize_{method}_variant")
            if "TaggedSerializer" in s.name and s["st_size"] == size]
    assert sym["st_info"]["type"] == "STT_FUNC"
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
    path = folder / "borrowed"
    im = Image(path / "10/tagged_arm_rmp")
    control = Image(folder / "control/10/tagged_arm_rmp")
    records, blob, helpers = [], bytearray(), {}
    for va, (method, size) in METHODS.items():
        start, symbol, raw, rows = candidate(path / "10", im, method, size)
        target = node.body(va)
        assert len(target) == len(raw) == len(im.body(start)) == size
        stats = compare(im.body(start), target, rows)
        assert stats["relocation_qualified"]
        bad, _, other, fields = candidate(folder / "control/10", control, method, size)
        negative = compare(other, target, fields)
        assert negative["non_relocation_difference_offsets"] == [90] and other[90] == 0
        assert compare(control.body(bad), target, fields)["non_relocation_difference_offsets"] == [90]
        refs = references(node, va, rows, va)
        linked = references(im, start, rows, va)
        assert linked[1]["destination"] != linked[2]["destination"]
        for ref, src, row in zip(refs, linked, rows, strict=True):
            if "length" not in ref or row["kind"] == 2:
                continue
            a = ref.get("through_slot", ref["destination"])
            b = src.get("through_slot", src["destination"])
            if hex(a) in helpers:
                assert helpers[hex(a)]["compiled_va"] == b
                continue
            info = dict(target=hex(a), helper=ref["name"], compiled_length=src["length"])
            if ref["name"].startswith("_rjem_"):
                assert ref["length"] != src["length"]
                h = dict(target_length=ref["length"], compiled_length=src["length"],
                         target_sha256=ref["sha256"], linked_sha256=src["sha256"])
            else:
                h, = arms.helper_checks(path, "10", node, [info], [row]).values()
            h.update(compiled_va=b, name=ref["name"])
            if h["target_length"] == h["compiled_length"]:
                h["linked"] = compare(im.body(b), node.body(a), h["relocations"])
            helpers[hex(a)] = h
        records.append(dict(start=va, end=va+size, symbol=symbol, source_offset=len(blob),
                            source_body_sha256=digest(raw), target_body_sha256=digest(target),
                            relocations=rows, comparison=compare(raw, target, rows), linked_comparison=stats,
                            unwind=unwind(node, va), compiled_unwind=unwind(im, start),
                            bindings=refs, linked=linked, linked_body=im.body(start).hex(),
                            control=negative,
                            control_body=other.hex(), control_relocations=fields))
        blob.extend(raw)
    return bytes(blob), dict(target_sha256=SHA, callers=callers(node), records=records, helpers=helpers)


def boundaries(t, va):
    # Check the borrowed Vec indirection, fallible reserve and post-growth fallback.
    assert t[30:41].hex() == ("4c8b6e404d8b7d004d8b27" if va == TUPLE else "488b6e404c8b7d004d8b27")
    assert t[45:50].hex() == t[54:59].hex() == "4939c40f84"
    grow, fallback, count, panic, result = ((469, 668, 249, 714, 604) if va == TUPLE
                                           else (459, 657, 245, 703, 593))
    assert (pc(t, va, 50), pc(t, va, 59)) == (va+grow, va+fallback)
    assert t[67:71].hex() == "c6040182"
    assert t[85:94].hex() == "48c744242002000000"
    assert t[count:count+9].hex() == "8b44243083f8ff0f84"
    assert pc(t, va, count+9) == va+panic
    assert t[grow+55:grow+60].hex() == "807c244000"
    assert t[grow+74:grow+84].hex() == "48b80300000026000000"
    if va == TUPLE:
        assert t[337:351].hex() == "4c89ee48c1e6064c89e848c1e83a"
        assert t[354:366].hex() == "4883c5f84839ee0f97c108c1"
    else:
        assert t[331:339].hex() == "48c1e004488d3480"
        assert int.from_bytes(t[341:349], "little") == ((1 << 63)-8)//80
    assert t[result:result+8].hex() == "48c7431000000000"


def verify(node, blob, doc):
    assert doc["target_sha256"] == SHA and doc["callers"] == callers(node)
    print("Vote calls", {k: hex(v["site"]) for k, v in doc["callers"]["calls"].items()})
    offset = 0
    for va, r in zip(METHODS, doc["records"], strict=True):
        target, rows = node.body(va), r["relocations"]
        size = METHODS[va][1]
        assert len(target) == size and r["start"] == va and r["end"] == va+size
        assert r["source_offset"] == offset
        raw = blob[offset:offset+size]
        offset += size
        assert r["target_body_sha256"] == digest(target) and r["source_body_sha256"] == digest(raw)
        assert references(node, va, rows, va) == r["bindings"]
        assert unwind(node, va) == r["unwind"]
        check_unwind(r["unwind"], r["compiled_unwind"])
        linked = bytes.fromhex(r["linked_body"])
        assert compare(linked, target, rows) == r["linked_comparison"]
        assert r["linked_comparison"]["relocation_qualified"]
        start = r["compiled_unwind"]["frame"]["start"]
        for row, ref in zip(rows, r["linked"], strict=True):
            assert pc(linked, start, row["offset"]) == ref["destination"]
        boundaries(target, va)
        m = compare(raw, target, rows)
        assert m == r["comparison"] and m["relocation_qualified"]
        other = bytes.fromhex(r["control_body"])
        negative = compare(other, target, r["control_relocations"])
        assert negative == r["control"] and negative["non_relocation_difference_offsets"] == [90]
        assert other[90] == 0
        print(hex(va), m["raw_equal_bytes"], "of", size, "raw, linked", r["linked_comparison"]["raw_equal_bytes"],
              "outside RELA", m["equal_non_relocation_bytes"], "of", size-60, "CFI agrees modulo placement and padding, LSDA identical")
        print("Control +85", other[85:94].hex(), "target", target[85:94].hex())
        mask = {i: k for k in OFFSETS[va] for i in range(k, k+4)}
        for i in range(size):
            bad = bytearray(raw)
            bad[i] ^= 1
            assert compare(bytes(bad), target, rows)["relocation_qualified"] == (i in mask)
            if i in mask:
                corrupted = bytearray(target)
                corrupted[i] ^= 1
                assert pc(corrupted, va, mask[i]) != pc(target, va, mask[i])
        for cut in (raw[:-1], raw + bytes(1)):
            try:
                compare(cut, target, rows)
            except ValueError:
                continue
            raise AssertionError("accepted wrong size")
    assert len(blob) == offset
    for addr, h in doc["helpers"].items():
        assert h["target_sha256"] == digest(node.body(int(addr, 16)))
        print(addr, h["name"], "target", h["target_length"], "compiled", h["compiled_length"],
              "differences", h.get("non_reloc_diffs", "extent mismatch"),
              "linked", h.get("linked", {}).get("relocation_qualified"))
    print("One bit per byte tested. Masked mutations change resolved operands. Both length controls rejected.")


def stable_fields(doc):
    # Path-dependent Rust hashes and link placement are retained in the
    # census. Compare invariant fields after independently checking bindings.
    rows = []
    for r in doc["records"]:
        shape = [(x["offset"], x["kind"], x["width"], x["addend"]) for x in r["relocations"]]
        rows.append((r["start"], r["comparison"], r["bindings"], shape, r["control_body"]))
    return rows, {k: (h["compiled_length"], h.get("non_reloc_diffs"))
                  for k, h in doc["helpers"].items()}


def check_build(node, blob, reference, folders):
    for folder in folders:
        raw, data = rebuild(node, folder)
        assert raw == blob and stable_fields(data) == stable_fields(reference)
        for r in data["records"]:
            check_unwind(r["unwind"], r["compiled_unwind"])


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    source, evidence = base + "/bodies.bin", base + "/census.json"
    windows = []
    require([(r["start"], r["end"]) for r in records] ==
            [(va, va+size) for va, (_, size) in METHODS.items()], "scope")
    for i, r in enumerate(records):
        va = r["start"]
        method = METHODS[va][0]
        windows.append(dict(id=WINDOW_PREFIX + "%x" % va,
            label=f"ValidatorL1VoteAction borrowed MessagePack, TaggedSerializer::serialize_{method}_variant",
            target="node115", component="action-wire", dependency="vendored-crates", start=va, end=r["end"],
            target_body_sha256=r["target_body_sha256"], evidence=evidence,
            source=dict(path=source, encoding="binary", offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
            source_kind="vendored serde 1.0.229 and adapted rmp-serde 1.3.0, rustc 1.95.0 ThinLTO",
            boundary_basis="Complete #115 .text FDE, equal symbol and CFI, identical LSDA. Called from 0x50cd9b0. See census for helper gaps.",
            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={source: bodies_sha, evidence: census_sha})


def register(rows):
    # Run the repository registrar once, then route its output to the owning shard.
    require(HERE == ROOT/REL, 'packet path')
    for w in load_registry(ROOT)['windows']:
        if w['target'] == 'node115' and not w['id'].startswith(WINDOW_PREFIX):
            for row in rows:
                require(w['end'] <= row['start'] or w['start'] >= row['end'], w['id'])
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        scratch = Path(tmp)
        folder = scratch/REL
        folder.mkdir(parents=True)
        for name in ('census.py', 'census.json', 'bodies.bin'):
            (folder/name).symlink_to(HERE/name)
        index = scratch/'research/byte-windows.json'
        index.write_text(json.dumps(dict(windows=[], evidence_sha256={})), encoding="utf-8")
        previous = register_census_delta.ROOT
        try:
            register_census_delta.ROOT = scratch
            register_census_delta.register(folder)
        finally:
            register_census_delta.ROOT = previous
        result = json.loads(index.read_bytes())
    for component, shard in [('action-wire', 'fp-action-wire')]:
        path = ROOT/'research/byte-windows'/(shard+'.json')
        doc = json.loads(path.read_bytes())
        doc['windows'] = [w for w in doc['windows'] if not w['id'].startswith(WINDOW_PREFIX)]
        doc['windows'].extend(w for w in result['windows'] if w['component'] == component)
        path.write_text(json.dumps(doc, separators=(',', ':'), ensure_ascii=False)+'\n', encoding="utf-8")
    pins = json.loads((ROOT/'research/byte-windows.json').read_bytes())['evidence_sha256']
    replace_windows(ROOT, {}, {**pins, **result['evidence_sha256']})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--builds", type=Path, nargs=2)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    require(__debug__, "assertions required")
    node = Image(ROOT / "artifacts/node/115/hl-node", SHA)
    print("RE-005 #3912", SHA)
    bodies, census = HERE / "bodies.bin", HERE / "census.json"
    if args.write:
        assert args.builds and args.builds[0].resolve() != args.builds[1].resolve()
        blob, doc = rebuild(node, args.builds[0])
        repeat_blob, repeat = rebuild(node, args.builds[1])
        assert blob == repeat_blob and stable_fields(doc) == stable_fields(repeat)
        doc["repeat"] = repeat
        bodies.write_bytes(blob)
        census.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    blob, doc = bodies.read_bytes(), json.loads(census.read_text(encoding="utf-8"))
    if args.builds:
        assert args.builds[0].resolve() != args.builds[1].resolve()
        check_build(node, blob, doc, args.builds)
        print("Two identical object bodies across two builds", len(blob), digest(blob))
    assert stable_fields(doc) == stable_fields(doc["repeat"])
    for build in (doc, doc["repeat"]):
        verify(node, blob, build)
    if args.register:
        register(doc["records"])
