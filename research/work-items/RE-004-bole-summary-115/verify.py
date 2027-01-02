"""RE-004 #3908. Compare the rebuilt lending summary with node #115 0x2bbc750 and 0x5494720."""
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import sys

import capstone

if not __debug__:
    raise SystemExit("assertions required")
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "research/work-items"
u = runpy.run_path(str(WORK / "RE-010-node115-dispatch-unwind/verify.py"))
d = runpy.run_path(str(WORK / "RE-010-node115-dispatch-switches/verify.py"))
objlib = runpy.run_path(str(WORK / "RE-010-node115-vote-event-handlers/verify.py"))
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402

ENTRY, TWIN, SIZE = 0x2BBC750, 0x5494720, 2387
NAME = "4bole5state7summary17h"
SLOTS = {0x64DFAF8: 0x63EFEC0, 0x64E71B8: 0x434F790, 0x64E4EA8: 0x4524E40}
DIVIDE, VALUE, OVERFLOW = SLOTS
# offset, relocation kind, part of the symbol, destination in the entry and in its twin
NEXT = (4, "btree..map..Iter", (0x2388380, 0x513F0B0))
SEARCH = (4, "11search_tree", (0x35BF460, 0x35BF460))
RING = (4, "16binary_search_by", (0x4556410, 0x4556410))
PLACE = (2, ".data.rel.ro..Lanon.", (0x644D5F0, 0x64AA2C0))
DIV, VAL, OVER = ((9, s, (a, a)) for s, a in
                  (("__udivti3", DIVIDE), ("4base7convert", VALUE), ("4base14overflow_event", OVERFLOW)))
FIELDS = [(0x145, DIV), (0x17A, NEXT), (0x22C, SEARCH), (0x26B, RING), (0x302, VAL), (0x3BD, VAL),
          (0x4BE, DIV), (0x514, VAL), (0x538, DIV), (0x550, PLACE), (0x559, OVER), (0x61F, VAL),
          (0x6C1, DIV), (0x70E, VAL), (0x768, DIV), (0x7BF, VAL), (0x7E8, DIV)]
FIELDS += [(at, role) for a, b in ((0x836, 0x83F), (0x857, 0x860), (0x878, 0x87E), (0x89D, 0x8A6), (0x8C8, 0x8D1))
           for at, role in ((a, PLACE), (b, OVER))]


def extract(directory):
    found = []
    for path in sorted(directory.glob("top-*.rcgu.o")):
        obj = objlib["Object"](path.read_bytes())
        for symbol, body, mask, cie, code, lsda in u["object_frames"](obj, {SIZE}):
            if NAME in symbol:
                section = {s: obj.sections[i]["name"] for s, i, _, _ in obj.functions}[symbol]
                rels = [dict(offset=at, width=4, kind=k, symbol=s, addend=add)
                        for at, k, s, _, _, add in objlib["relocations"](obj, section)]
                found.append((symbol, body, bytes(mask), cie, code, lsda, rels))
    assert len(found) == 1, len(found)
    return found[0]


def place(va, body, rels, fields, target):
    """Link the object text at `va` with explicit destinations and require the target bytes."""
    out = bytearray(body)
    for r, (at, kind, part, dst) in zip(rels, fields, strict=True):
        assert (r["offset"], r["kind"], r["addend"]) == (at, kind, -4) and part in r["symbol"]
        assert out[at:at+4] == bytes(4)
        assert -(1 << 31) <= dst - 4 - va - at < (1 << 31), "displacement range"
        struct.pack_into("<i", out, at, dst - 4 - va - at)
    assert out == target
    return sha256(out).hexdigest()


def operands(va, target, fields):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    code = list(md.disasm(target, va))
    assert sum(i.size for i in code) == len(target)
    ends = {i.address + i.size: i for i in code}
    for at, kind, _, dst in fields:
        i = ends[va + at + 4]
        if kind == 4:
            assert i.mnemonic == "call" and i.operands[0].imm == dst
        else:
            assert i.mnemonic in (("lea",) if kind == 2 else ("call", "mov"))
            assert i.disp_offset == i.size - 4 and i.address + i.size + i.disp == dst
    return len(code)


def main(first, second, write):
    row = extract(first)
    assert row == extract(second), "builds differ"
    symbol, body, mask, cie, code, lsda, rels = row
    blob = d["NODE"].read_bytes()
    assert sha256(blob).hexdigest() == d["SHA"]
    f = u["Frames"](d["read_target"](blob))
    rel = f.image.relative()
    assert all(rel[slot] == dst and dst in f.at for slot, dst in SLOTS.items())
    for p in PLACE[2]:
        n, line, col = struct.unpack("<QII", f.read(p + 8, 16))
        assert (f.read(rel[p], n), line, col) == (b"l1/src/qtys/mod.rs", 833, 1)
    print("RE-004 #3908 Linux x86-64 node #115", d["SHA"])
    assert sum(mask) == 4 * len(FIELDS) and lsda is None
    records = []
    for k, va in enumerate((ENTRY, TWIN)):
        native, target = f.get(va), f.read(va, SIZE)
        assert native["size"] == SIZE
        surplus = u["compare"](native, f.read, cie, code, lsda)
        fields = [(at, kind, part, dst[k]) for at, (kind, part, dst) in FIELDS]
        placed = place(va, body, rels, fields, target)
        count = operands(va, target, fields)
        stats = compare(body, target, rels)
        assert stats["relocation_qualified"]
        for i in range(SIZE + len(fields)):
            damaged, plan = bytearray(target), list(fields)
            if i < SIZE:
                damaged[i] ^= 1
            else:
                at, kind, part, dst = plan[i - SIZE]
                plan[i - SIZE] = at, kind, part, dst + 1
            try:
                place(va, body, rels, plan, damaged)
            except AssertionError:
                continue
            raise ValueError(f"mutation accepted {va:#x} {i}")
        print(f"{va:#x} {stats['raw_equal_bytes']}/{SIZE} raw, {SIZE - sum(mask)} equal outside {len(fields)} fields,",
              f"{count} instructions, all fields placed, CFI equal (nop surplus {surplus}), no LSDA")
        print("  ", SIZE, "byte mutations and", len(fields), "destination shifts rejected")
        records.append(dict(start=va, end=va + SIZE, fde=native["fde"], symbol=symbol, source_offset=0,
                            source_body_sha256=sha256(body).hexdigest(),
                            target_body_sha256=sha256(target).hexdigest(), placed_sha256=placed,
                            relocations=rels, placements=fields, comparison=stats,
                            cie=cie.hex(), source_cfi=code.hex(), target_cfi=native["code"].hex()))
    same = [va for va, fde in f.at.items() if struct.unpack("<I", f.read(fde + 12, 4))[0] == SIZE]
    hits = [va for va in same if u["same_text"](body, mask, f.read(va, SIZE))]
    assert hits == [ENTRY, TWIN], hits
    print("masked matches", [hex(v) for v in hits], "among", len(same), "FDEs of this size")
    doc = dict(target_sha256=d["SHA"], records=records, same_size=len(same))
    for name, data in (("bodies.bin", body), ("records.json", (json.dumps(doc, indent=1) + "\n").encode())):
        if write:
            (HERE / name).write_bytes(data)
        assert (HERE / name).read_bytes() == data, name
        print(name, sha256(data).hexdigest())


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3:] == ["--write"])
