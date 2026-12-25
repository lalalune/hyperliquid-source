"""Follow both linked vote serializers to the actual map drops in their own units."""
import json
from pathlib import Path
import sys

from elftools.elf.elffile import ELFFile
import check

ROOT = Path("research/work-items/RE-010-alt-action-serializers")
SPECS = {
    0x50ef840: (204, [36, 78, 120, 158, 186, 194, 200],
                [[2142, 5082, 5116, 5150, 5184], [2135, 4959, 4993, 5027, 5061]]),
    0x50ef910: (224, [36, 78, 124, 174, 206, 214, 220],
                [[4362, 5045], [4376, 4922]]),
}
KINDS = [9, 4, 9, 4, 9, 4, 9]
SLOTS = [0x64df4a0, 0x5b20290, 0x64df4a0, 0x5b20290, 0x64df4a0, 0x63f0a50, 0x64df4c0]


def mismatch(a, b, offsets):
    assert len(a) == len(b)
    mask = {k for o in offsets for k in range(o, o+4)}
    assert len(mask) == 28 and max(mask) < len(a)
    return [k for k in range(len(a)) if k not in mask and a[k] != b[k]]


def metadata(image, va):
    f = image.frames[va]
    frame = image.read(f["fde"], 104)
    assert int.from_bytes(frame[:4], "little") == 100
    assert check.pc(frame, f["fde"], 8) == va+4
    assert check.pc(frame, f["fde"], 17) == f["lsda"]+4
    lsda = image.read(f["lsda"], 28)
    assert lsda[:3] == bytes.fromhex("ff9b15")
    return frame[12:17]+frame[21:], lsda


def objects(release, symbol):
    for path in release.glob("deps/shared-*.shared.*.rcgu.o"):
        with path.open("rb") as fp:
            obj = ELFFile(fp)
            for s in obj.iter_sections():
                if not s.name.startswith(".text."+symbol+"17h"):
                    continue
                table = obj.get_section_by_name(".rela"+s.name)
                rel = list(table.iter_relocations())
                assert [r["r_info_type"] for r in rel] == KINDS
                assert all(r["r_addend"] == -4 for r in rel)
                yield s.data(), [r["r_offset"] for r in rel]


def destinations(image, start, offsets):
    body = image.body(start)
    slots = [check.pc(body, start, k) for k in offsets]
    assert slots[0] == slots[2] == slots[4] and slots[1] == slots[3]
    assert image.read(slots[5], 2) == b"\xff\x25"
    assert len(image.body(slots[1])) == 1005
    assert len(image.body(image.relative[slots[6]])) == 20
    return slots


def compare(node, va, ref, folders):
    length, offsets, sites = SPECS[va]
    target = node.body(va)
    assert len(target) == length == ref["end"]-va
    assert [r["offset"] for r in ref["relocations"]] == offsets
    assert [r["kind"] for r in ref["relocations"]] == KINDS
    assert all(r["width"] == 4 and r["addend"] == -4 for r in ref["relocations"])
    off = ref["source_offset"]
    pos = (ROOT / "bodies.bin").read_bytes()[off:off+length]
    assert check.digest(pos) == ref["source_body_sha256"]
    assert not mismatch(target, pos, offsets)
    assert destinations(node, va, offsets) == SLOTS
    assert node.relative[SLOTS[0]] == 0x635de30 and node.relative[SLOTS[6]] == 0x1680cab
    assert target[14:28].hex() == "488b77184889f048f7d8700e730c"
    print(hex(va), node.frames[va], "target", check.digest(target))
    print("RE-010 object", check.digest(pos), "raw", sum(a == b for a, b in zip(pos, target)),
          "of", length, "fixed equal", length-28, "offsets", offsets)
    print("node destinations", [hex(x) for x in SLOTS])
    cfi, lsda = metadata(node, va)
    print("range/augmentation/CFI", cfi.hex(), "LSDA", lsda.hex())
    for size, addresses in zip((5208, 5085), sites):
        base = 0x50cd9b0 if size == 5208 else 0x50d0cc0
        b = node.body(base)
        assert len(b) == size
        for k in addresses:
            assert b[k-1] == 232 and check.pc(b, base, k) == va
        print("node calls", [hex(base+k-1) for k in addresses])
    negative = set()
    for folder in folders:
        release = folder / "x86_64-unknown-linux-gnu/release"
        rows = list(objects(release, ref["symbol"]))
        # Local copies with the same Rust symbol can have different machine code.
        local = set()
        for owned, addresses in enumerate(sites):
            check.profile(owned)
            im, start, _, _, rel = check.extract(folder)
            linked = im.body(start)
            calls = [k for k, (kind, name) in rel.items() if kind == 4 and ref["symbol"] in name]
            assert [check.target_offset(k) for k in calls] == addresses
            assert all(linked[k-1] == 232 for k in calls)
            local.update(check.pc(linked, start, k) for k in calls)
        active, = local
        actual = im.body(active)
        assert len(actual) == length
        assert actual[14:23].hex() == "488b77184885f67e0c"
        raw, = {b for b, fields in rows if fields == [31]+offsets[1:]
                and not mismatch(b, actual, fields)}
        negative.add(raw)
        assert metadata(im, active) == (cfi, lsda)
        destinations(im, active, [31]+offsets[1:])
        assert raw != pos
        assert mismatch(target, raw, [31]+offsets[1:])
        if length == 224:
            assert any(b == pos and fields == offsets for b, fields in rows)
            # Require a linked matching copy of the very same mangled symbol.
            syms = list(im.elf.get_section_by_name(".symtab").iter_symbols())
            names = {s.name for s in syms if s["st_value"] == active}
            alternatives = [s["st_value"] for s in syms if s.name in names
                            and s["st_value"] != active and s["st_size"] == length
                            and not mismatch(pos, im.body(s["st_value"]), offsets)]
            assert alternatives
            for other in alternatives:
                assert metadata(im, other) == (cfi, lsda)
                destinations(im, other, offsets)
    raw, = negative
    assert mismatch(pos, pos[:-1]+bytes([pos[-1]^1]), offsets) == []
    assert mismatch(pos, pos[:24]+bytes([pos[24]^1])+pos[25:], offsets) == [24]
    print("two builds, reached object", check.digest(raw), raw.hex())
    bad = mismatch(target, raw, [31]+offsets[1:])
    print("reached raw", sum(a == b for a, b in zip(target, raw)), "of", length,
          "fixed equal", length-28-len(bad), "of", length-28)
    print("mismatches outside reached RELA fields", bad)
    print("same CFI and LSDA, different cleanup. Branch mutation rejected, masked byte invisible.")
    if length == 224:
        print("Both builds contain a different linked copy with the same symbol and all fixed bytes equal.")


def main():
    folders = list(map(Path, sys.argv[1:]))
    assert len(folders) == 2 and folders[0].resolve() != folders[1].resolve()
    node = check.Image(Path("artifacts/node/115/hl-node"), check.SHA)
    data = json.loads((ROOT / "comparison.json").read_text())
    assert data["target_sha256"] == check.SHA
    print(check.SHA)
    for va in SPECS:
        ref, = [r for r in data["records"] if r["start"] == va]
        compare(node, va, ref, folders)


if __name__ == "__main__":
    main()
