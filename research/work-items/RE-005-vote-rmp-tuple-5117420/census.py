"""RE-005 #3912. Check the owned MessagePack tuple variant in ValidatorL1VoteAction statically."""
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

REL = 'research/work-items/RE-005-vote-rmp-tuple-5117420'
WINDOW_PREFIX = 'node115-aw-vote-rmp-tuple-'
VA = 0x5117420
# Offsets of the four-byte object operands, not instruction starts.
REFS = {
    110: (4, "serialize_entry", 0x530dca0),
    151: (4, "write_str", 0x57cf5d0),
    215: (4, "write_str", 0x57cf5d0),
    350: (9, "handle_error", 0x64df498),
    397: (9, "_rjem_sdallocx", 0x64df4a0),
    416: (9, "_rjem_malloc", 0x64df480),
    537: (4, "do_reserve_and_handle", 0x5963a10),
    556: (2, "location", 0x64a46c8),
    562: (9, "panic_const_add_overflow", 0x64df520),
    594: (9, "_rjem_sdallocx", 0x64df4a0),
    605: (4, "_Unwind_Resume", 0x63f0a50),
    626: (4, "_Unwind_Resume", 0x63f0a50),
    645: (9, "_rjem_sdallocx", 0x64df4a0),
    656: (4, "_Unwind_Resume", 0x63f0a50),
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
    assert fde[12:17].hex() == "9402000004"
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



def callers(node):
    dispatch = 0x4d8879a
    block = node.read(dispatch-101, 106)
    assert 0x4d86d80 <= dispatch-101 and dispatch+5 <= node.frames[0x4d86d80]["end"]
    parent = 0x50d0cc0
    assert block[101] == 0xe8 and pc(block, dispatch-101, 102) == parent
    for i, word in enumerate((b"Action", b"ValidatorL1Vote", b"type", b"validatorL1Vote")):
        k = 7 + 21*i
        assert node.read(pc(block, dispatch-101, k), len(word)) == word
        assert int.from_bytes(block[k+14:k+18], "little") == len(word)
    body = node.body(parent)
    assert len(body) == 5085
    sites = [parent+i for i, b in enumerate(body[:-4]) if b == 0xe8
             and pc(body, parent, i+1) in (VA, 0x51183e0)]
    assert sites == [0x50d0df6, 0x50d0eca, 0x50d0f96, 0x50d106a, 0x50d115d]
    calls = {}
    for site, variant in zip(sites, "GCPQE", strict=True):
        raw = node.read(site-17, 22)
        name = pc(raw, site-17, 3)
        assert raw[:3].hex() == "4c8d0d" and node.read(name, 1) == variant.encode()
        fields, dest = (5, 0x51183e0) if variant == "E" else (2, VA)
        assert raw[7:18] == bytes.fromhex("4889e74889d66a") + bytes([fields, 106, 1, 232])
        assert pc(raw, site-17, 18) == dest
        calls[variant] = dict(site=site, literal=name, target=dest, block=raw.hex())
    return dict(dispatch_site=dispatch, dispatch=block.hex(), parent=parent, calls=calls)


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
    sym, = [s for s in symbols(im, "serialize_tuple_variant")
            if "TaggedSerializer" in s.name and s["st_size"] == 660]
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
    im = Image(folder / "8/tagged_arm_rmp")
    control = Image(folder / "2/tagged_arm_rmp")
    start, symbol, raw, rows = candidate(folder / "8", im)
    target = node.body(VA)
    assert len(target) == len(raw) == len(im.body(start)) == 660
    linked_stats = compare(im.body(start), target, rows)
    assert linked_stats["relocation_qualified"]
    bad, = [s for s in symbols(control, "serialize_tuple_variant") if "TaggedSerializer" in s.name]
    assert bad["st_size"] == len(control.body(bad["st_value"])) == 637
    refs, linked = references(node, VA, rows), references(im, start, rows)
    assert linked[1]["destination"] == linked[2]["destination"]
    assert rows[1]["symbol"] == rows[2]["symbol"]
    helpers = {}
    for ref, src, row in zip(refs, linked, rows, strict=True):
        if ref["offset"] not in (110, 151, 350, 537, 562):
            continue
        a = ref.get("through_slot", ref["destination"])
        b = src.get("through_slot", src["destination"])
        info = dict(target=hex(a), helper=ref["name"], compiled_length=src["length"])
        h, = arms.helper_checks(folder, "8", node, [info], [row]).values()
        if h["target_length"] == h["compiled_length"]:
            h["linked"] = compare(im.body(b), node.body(a), h["relocations"])
        helpers[hex(a)] = h
    record = dict(start=VA, end=VA+len(raw), symbol=symbol, source_offset=0,
                  source_body_sha256=digest(raw), target_body_sha256=digest(target),
                  relocations=rows, comparison=compare(raw, target, rows), linked_comparison=linked_stats,
                  unwind=unwind(node, VA), compiled_unwind=unwind(im, start),
                  callers=callers(node), bindings=refs, linked=linked,
                  helpers=helpers, control=dict(units=2, length=bad["st_size"],
                      sha256=digest(control.body(bad["st_value"]))))
    return raw, dict(target_sha256=SHA, records=[record])


def verify(node, blob, doc):
    r, = doc["records"]
    target, rows = node.body(VA), r["relocations"]
    assert doc["target_sha256"] == SHA and len(blob) == len(target) == 660
    assert r["start"] == VA and r["end"] == VA+660 and r["source_offset"] == 0
    assert r["target_body_sha256"] == digest(target) and r["source_body_sha256"] == digest(blob)
    assert references(node, VA, rows) == r["bindings"] and callers(node) == r["callers"]
    assert unwind(node, VA) == r["unwind"]
    check_unwind(r["unwind"], r["compiled_unwind"])
    m = compare(blob, target, rows)
    assert m == r["comparison"] and m["relocation_qualified"]
    print(hex(VA), m["raw_equal_bytes"], "of 660 raw,", m["equal_non_relocation_bytes"],
          "of 604 outside RELA, CFI and 32-byte LSDA equal")
    print("Linked raw", r["linked_comparison"]["raw_equal_bytes"])
    print("Call sites", {k: hex(v["site"]) for k, v in r["callers"]["calls"].items()}, "control", r["control"])
    for addr, h in r["helpers"].items():
        assert h["target_sha256"] == digest(node.body(int(addr, 16)))
        print(addr, "target", h["target_length"], "compiled", h["compiled_length"],
              "differences", h.get("non_reloc_diffs", "extent mismatch"),
              "linked", h.get("linked", {}).get("relocation_qualified"))
    assert target[28:33].hex() == "4939070f84" and pc(target, VA, 33) == VA+511
    assert target[51:55].hex() == "c6040182"
    assert target[229:236].hex() == "8b44242083f8ff"
    assert target[236:238].hex() == "0f84" and pc(target, VA, 238) == VA+553
    assert target[315:329].hex() == "4c89ee48c1e6064c89e848c1e83a"
    assert target[332:346].hex() == "4883c5f84839ee0f97c108c17439"
    assert target[403:408].hex() == "4885f6741b" and target[435:443].hex() == "b8080000004531ed"
    limit = ((1 << 63) - 8) // 64
    assert limit * 64 <= (1 << 63) - 8 < (limit + 1) * 64
    assert target[477:485].hex() == "48c7431000000000"
    assert target[511:527].hex() == "ba01000000b90100000041b801000000"
    assert r["control"]["length"] == 637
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
    require([(r["start"], r["end"]) for r in records] == [(VA, VA+660)], "scope")
    for i, r in enumerate(records):
        va = r["start"]
        windows.append(dict(id=WINDOW_PREFIX + "%x" % va, label="ValidatorL1VoteAction owned MessagePack, TaggedSerializer::serialize_tuple_variant",
            target="node115", component="action-wire", dependency="vendored-crates", start=va, end=r["end"],
            target_body_sha256=r["target_body_sha256"], evidence=evidence,
            source=dict(path=source, encoding="binary", offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
            source_kind="vendored serde 1.0.229 rebuild, rustc 1.95.0 ThinLTO",
            boundary_basis="Complete node #115 .text FDE and equal symbol extent, CFI and LSDA equal. Four calls from ValidatorL1VoteAction at 0x50d0cc0. Placement and helper differences in census.",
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
    if args.register:
        register(json.loads(census.read_text(encoding="utf-8"))["records"])
