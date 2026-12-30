"""RE-005 #3912. VoteGlobalAction B, named MessagePack and pretty JSON."""
import argparse
import importlib.util
import json
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "asset", HERE.parent / "RE-005-i3912-vote-global-asset/census.py")
asset = importlib.util.module_from_spec(spec)
spec.loader.exec_module(asset)
arms = asset.arms
Image, SHA, digest, pc, compare = arms.Image, arms.SHA, arms.digest, arms.pc, arms.compare

WINDOW_PREFIX = "node115-aw-vote-asset-pointer-"
RMP, JSON = 0x25c2c90, 0x25c3a90
SPECS = {RMP: ("named MessagePack", 396), JSON: ("pretty JSON", 388)}
DEST = [(9, "_rjem_malloc", 0x64df480), (2, "AssetWire", 0x5edf4d),
        (9, "_rjem_malloc", 0x64df480), (9, "grow_one", 0x64e5f90),
        (9, "handle_alloc_error", 0x64df490), (9, "handle_alloc_error", 0x64df490),
        (4, "drop_in_place", 0x25f9e80), (9, "panic_in_cleanup", 0x64df4c0),
        (4, "drop_in_place", 0x25f9e80), (9, "panic_in_cleanup", 0x64df4c0),
        (4, "drop_in_place", 0x25f9e80), (4, "_Unwind_Resume", 0x63f0a50),
        (9, "panic_in_cleanup", 0x64df4c0)]
OFFSETS = {
    RMP: [42, 96, 126, 211, 309, 327, 340, 348, 359, 367, 378, 386, 392],
    JSON: [38, 94, 124, 212, 295, 313, 328, 336, 349, 357, 370, 378, 384],
}
# Reuse the existing tuple writer checker with the two new site maps.
asset.REFS = {va: dict(zip(offsets, DEST, strict=True)) for va, offsets in OFFSETS.items()}


def caller(node, va):
    if va == RMP:
        dispatcher, edge, parent = 0x2bce570, 0x2bcfd4f, 0x28ebdf0
        table, k, block, literal = 0x5fc954, 40, 0x28ee144, 0x28ee155
        ctor, first, second = 0x28ee171, 0x28ee1e9, 0x28ee207
        targets = [0x2611ac0, 0x25c3770, va]
        prefix = "4983c6084889e7488d7424584c89f2"
        assert node.read(parent+21, 13).hex() == "4883e914ba4d000000480f43d1"
    else:
        dispatcher, edge, parent = 0x2bc95f0, 0x2bcabc9, 0x28f3eb0
        table, k, block, literal = 0x5fceac, 29, 0x28f5fd2, 0x28f5fed
        ctor, first, second = 0x28f6004, 0x28f6053, 0x28f606d
        targets = [0x26115f0, 0x25c2fc0, va]
        prefix = "4889de4883c608488d7c2418"
        assert node.read(parent+13, 13).hex() == "4883e814b94d000000480f43c8"
    assert dispatcher <= edge < node.frames[dispatcher]["end"]-4
    assert parent <= block < ctor < first < second < node.frames[parent]["end"]-4
    for site, dst in zip([edge, ctor, first, second], [parent, *targets], strict=True):
        code = node.read(site, 5)
        assert code[0] == 0xe8 and pc(code, site, 1) == dst
    assert pc(node.body(parent), parent, k) == table
    slots = [table + struct.unpack("<i", node.read(table+4*i, 4))[0] for i in (25, 26, 27)]
    assert slots[1] == block and len(set(slots)) == 3
    name = node.read(literal, 7)
    assert name[:3].hex() == "4c8d0d" and node.read(pc(name, literal, 3), 1) == b"B"
    assert node.read(second-len(prefix)//2, len(prefix)//2).hex() == prefix
    first_body = node.body(targets[1])
    addr_off, call_off, user_off = (24, 37, 130) if va == RMP else (19, 32, 119)
    assert first_body[call_off-1] == 0xe8 and pc(first_body, targets[1], call_off) == 0x2508630
    assert pc(first_body, targets[1], addr_off) == 0x5ed201 and node.read(0x5ed201, 7) == b"Address"
    assert pc(first_body, targets[1], user_off) == 0x45a0ec and node.read(0x45a0ec, 4) == b"User"
    return dict(first_element_sha256=digest(first_body), dispatcher=hex(dispatcher), site=hex(edge), parent=hex(parent),
                table=hex(table), adjacent_slots=list(map(hex, slots)), arm=node.read(block, second+5-block).hex(),
                calls={hex(i): hex(t) for i, t in zip((ctor, first, second), targets)})


def rebuild(node, folder):
    im, ctrl = [Image(folder/m/"asset85") for m in ("asset", "control")]
    records, blob = [], bytearray()
    for va, (family, size) in SPECS.items():
        start, symbol, raw, rows = asset.candidate(folder/"asset", im, size)
        bad, _, neg, rels = asset.candidate(folder/"control", ctrl, size)
        target = node.body(va)
        assert len(target) == len(raw) == len(im.body(start)) == len(neg) == len(ctrl.body(bad)) == size
        assert compare(im.body(start), target, rows)["relocation_qualified"]
        literal = pc(ctrl.body(bad), bad, OFFSETS[va][1])
        assert ctrl.read(literal, 11) == b"Unvalidated"
        refs = asset.references(node, va, rows, va)
        linked = asset.references(im, start, rows, va)
        helpers = {}
        for ref, src, row in zip(refs, linked, rows, strict=True):
            if "length" not in ref or ref["name"] == "_rjem_malloc":
                continue
            a = ref.get("through_slot", ref["destination"])
            b = src.get("through_slot", src["destination"])
            if hex(a) in helpers:
                continue
            info = dict(target=hex(a), helper=ref["name"], compiled_length=src["length"])
            h, = arms.helper_checks(folder, "asset", node, [info], [row]).values()
            if h["target_length"] == h["compiled_length"]:
                assert compare(im.body(b), node.body(a), h["relocations"])["non_relocation_difference_offsets"] == h["non_reloc_diffs"]
            helpers[hex(a)] = h
        records.append(dict(start=va, end=va+size, symbol=symbol, source_offset=len(blob),
            source_body_sha256=digest(raw), target_body_sha256=digest(target),
            relocations=rows, comparison=compare(raw, target, rows),
            unwind=asset.unwind(node, va), compiled_unwind=asset.unwind(im, start),
            caller=caller(node, va), bindings=refs, linked=linked, helpers=helpers,
            control=dict(literal="Unvalidated", raw=neg.hex(), relocations=rels, comparison=compare(neg, target, rels))))
        blob.extend(raw)
    return bytes(blob), dict(target_sha256=SHA, records=records)


def verify(node, blob, doc):
    assert doc["target_sha256"] == SHA
    assert [r["start"] for r in doc["records"]] == list(SPECS)
    pos = 0
    for r in doc["records"]:
        va = r["start"]
        family, size = SPECS[va]
        body = node.body(va)
        assert len(body) == size and r["end"] == va + size and r["source_offset"] == pos
        raw = blob[pos:pos+size]
        pos += size
        rows = r["relocations"]
        assert r["source_body_sha256"] == digest(raw) and r["target_body_sha256"] == digest(body)
        assert r["caller"] == caller(node, va)
        assert r["bindings"] == asset.references(node, va, rows, va)
        assert r["unwind"] == asset.unwind(node, va)
        for key, skip in (("cie", set(range(19, 23))), ("fde", set(range(4, 12)) | set(range(17, 21))),
                          ("lsda", set())):
            a, b = (bytes.fromhex(r[x][key]) for x in ("unwind", "compiled_unwind"))
            assert len(a) == len(b) and all(a[i] == v for i, v in enumerate(b) if i not in skip)
        assert r["compiled_unwind"]["personality_size"] == r["unwind"]["personality_size"] == 1439
        assert set(r["helpers"]) == {"0x43bbb80", "0x141e251", "0x25f9e80", "0x1680cab"}
        for dst, h in r["helpers"].items():
            assert h["target_sha256"] == digest(node.body(int(dst, 16)))
            if dst == "0x43bbb80":
                assert (h["compiled_length"], h["target_length"]) == (88, 100)
            else:
                assert h["non_reloc_diffs"] == []
        m = compare(raw, body, rows)
        assert m == r["comparison"] and m["relocation_qualified"]
        ctrl = r["control"]
        negative = bytes.fromhex(ctrl["raw"])
        assert ctrl["literal"] == "Unvalidated" and len(negative) == len(body)
        cm = compare(negative, body, ctrl["relocations"])
        diff = 110 if va == RMP else 108
        assert cm == ctrl["comparison"] and cm["non_relocation_difference_offsets"] == [diff]
        assert body[diff] == 9 and negative[diff] == 11
        placed = bytearray(raw)
        mask = {}
        for off, (_, _, dst) in asset.REFS[va].items():
            assert raw[off:off+4] == bytes(4)
            struct.pack_into("<i", placed, off, dst-va-off-4)
            mask.update({off+i: off for i in range(4)})
        assert placed == body
        for i in range(size):
            changed = bytearray(body)
            changed[i] ^= 1
            assert compare(raw, changed, rows)["relocation_qualified"] == (i in mask)
            if i in mask:
                k = mask[i]
                assert pc(changed, va, k) != pc(body, va, k)
        for other in (raw[:-1], raw+b"\0"):
            try:
                compare(other, body, rows)
            except ValueError:
                continue
            raise AssertionError("wrong extent accepted")
        print(hex(va), family, m["raw_equal_bytes"], "/", size, "raw,",
              m["equal_non_relocation_bytes"], "/", size-len(mask), "fixed. 13 fields.",
              "CFI and 49 LSDA bytes equal. Unvalidated differs at", diff)
    assert pos == len(blob)
    print("All per-byte flips and extent mutations checked. No helper windows.")
def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    source, evidence = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, r in enumerate(records):
        va = r["start"]
        windows.append(dict(id=WINDOW_PREFIX + "%x" % va, label=f"VoteGlobalAction B {SPECS[va][0]}, borrowed optional AssetWire ({hex(va)})",
            target="node115", component="action-wire", dependency="vendored-crates", start=va, end=r["end"],
            target_body_sha256=r["target_body_sha256"], evidence=evidence,
            source=dict(path=source, encoding="binary", offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
            source_kind="vendored serde 1.0.229 rebuild, rustc 1.95.0 ThinLTO",
            boundary_basis="Complete node #115 .text FDE and equal symbol extent, CFI and LSDA equal. VoteGlobalAction B tuple site in census. Placement and helper differences in census.",
            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={source: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--builds", type=Path, nargs=2)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit("assertions required")
    node = Image(ROOT / "artifacts/node/115/hl-node", SHA)
    print("RE-005 #3912", SHA)
    bodies, census = HERE / "bodies.bin", HERE / "census.json"
    if args.builds:
        a, b = args.builds
        assert a.resolve() != b.resolve()
        blob, doc = rebuild(node, a)
        assert (blob, doc) == rebuild(node, b)
        if args.write:
            bodies.write_bytes(blob)
            census.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
        assert (blob, doc) == (bodies.read_bytes(), json.loads(census.read_text(encoding="utf-8")))
    verify(node, bodies.read_bytes(), json.loads(census.read_text(encoding="utf-8")))
