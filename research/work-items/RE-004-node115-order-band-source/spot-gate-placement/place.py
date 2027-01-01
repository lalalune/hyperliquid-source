"""Use independent neighbouring callers to select layout before comparing."""
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "spot-gate-body"))
from body import (base, bounds, code, cs, differences, elf, end, im, md, name,
                  pin, relocs, section, sections, target)

print("RE-004 #3908", pin, cs.__version__, elf.sha(code))
dynamic = im.relocs()


def decode(start):
    stop, = [y for x, y in bounds if x == start]
    seq = list(md.disasm(im.get(start, stop-start), start))
    assert seq[-1].address+seq[-1].size == stop
    print("FDE", hex(start), hex(stop), elf.sha(im.get(start, stop-start)))
    return seq


def rip(i):
    assert any(o.type == cs.x86.X86_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP
               for o in i.operands)
    return i.address+i.size+i.disp


neighbor = decode(max(x for x, y in bounds if y <= base))
calls, records, slots = [], [], []
for i in neighbor:
    if i.mnemonic == "call":
        if i.operands[0].type == cs.x86.X86_OP_IMM:
            dest = i.operands[0].imm
            calls.append(dest)
        else:
            dest = rip(i)
            slots.append(dest)
    elif i.mnemonic == "lea" and i.operands[1].mem.base == cs.x86.X86_REG_RIP:
        dest = rip(i)
        records.append(dest)
    else:
        continue
    print(hex(i.address), i.bytes.hex(), i.mnemonic, hex(dest))
h, r, again, a = calls
assert h == again and len(set(calls)) == 3
helpers = {"4hash": h, "5route": r, "5asset": a}
slot, = set(slots)
assert len(slots) == 3 and dynamic[slot][:2] == (8, 0x1680cbf)
assert any(x == 0x1680cbf for x, y in bounds)
print("bounds slot", hex(slot), hex(dynamic[slot][1]))

# Keep compiler location and target provenance distinct.
locations = {}
alternates = {}
for addr in sorted(set(records)):
    kind, path, _ = dynamic[addr]
    assert kind == 8
    tail = im.get(addr+8, 16)
    length, line, column = struct.unpack("<QII", tail)
    suffix = im.get(path, length)
    site, = [n for n, (p, l, c) in {
        124: (b"l1/src/spot_meta.rs", 590, 25),
        100: (b"indexmap/src/map.rs", 762, 26)
    }.items() if suffix.endswith(p) and (l, c) == (line, column)]
    locations[site] = addr
    alternates[addr] = [x for x, t in dynamic.items() if x != addr and
                        t[:2] == (8, path) and im.get(x+8, 16) == tail]
    print("location", hex(addr), hex(path), tail.hex(), suffix[-19:].decode(),
          line, column, "other copies", len(alternates[addr]))
assert len(locations) == 2

# Consume compiler-derived vendored comparisons only as independent witnesses.
found = set()
registry = json.loads(Path("research/byte-windows.json").read_bytes())


def audit(rows):
    for row in rows:
        x, y = row["start"], row["end"]
        if row["target"] != "node115":
            continue
        if "--check-overlap" in sys.argv:
            assert y <= base or x >= end, row["id"]
        if x not in calls:
            continue
        src = row["source"]
        pos = src["offset"]
        data = Path(src["path"]).read_bytes()[pos:pos+y-x]
        assert (x, y) in bounds and data == im.get(x, y-x)
        assert elf.sha(data) == src["body_sha256"] == row["target_body_sha256"]
        print(row["id"], hex(x), len(data), elf.sha(data))
        found.add(x)


audit(registry["windows"])
for shard in registry["shards"]:
    audit(json.loads(Path(shard).read_bytes())["windows"])
assert found == set(calls)
if "--check-overlap" in sys.argv:
    print("no registry overlap", hex(base), hex(end))

constants = {}
for i in decode(0x4488300):
    if i.mnemonic in {"movq", "movapd", "addsd", "movsd", "mulsd"} and any(
            o.type == cs.x86.X86_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP
            for o in i.operands):
        addr = rip(i)
        literal = im.get(addr, 16 if i.mnemonic in {"movapd", "movq"} else 8)
        constants.setdefault(literal, set()).add(addr)
        print(hex(i.address), i.bytes.hex(), hex(addr), literal.hex())

placed = bytearray(code)
selected = {}
for off, (kind, sym, addend) in relocs.items():
    label = name(sym)
    sec = sections[sym[3]]["name"]
    if kind == 4:
        dest, = [v for k, v in helpers.items() if label.startswith("_ZN4spot"+k+"17h")]
    elif kind == 9:
        assert "panic_bounds_check" in label
        dest = slot
    elif sec.startswith(".rodata.cst"):
        width = int(sec.removeprefix(".rodata.cst"))
        literal = section(sec)[sym[4]:sym[4]+width]
        dest, = constants[literal]
    else:
        assert sec.startswith(".data.rel.ro.")
        _, length, line, column = struct.unpack("<QQII", section(sec))
        assert length == len("src/node115-spot-price-band/spot_gate.rs")
        assert (line, column) in {(124, 17), (100, 13)}
        dest = locations[line]
        label = f"spot_gate.rs:{line}:{column}"
    selected[off] = dest
    struct.pack_into("<i", placed, off, dest+addend-(base+off))
    print(hex(off), label, hex(dest), placed[off:off+4].hex())

print("placed", elf.sha(placed), placed.hex())
print("target", elf.sha(target), target.hex())
assert not differences(placed)
rejected = 0
for off, dest in selected.items():
    for wrong in [dest+8] + alternates.get(dest, []):
        bad = placed.copy()
        struct.pack_into("<i", bad, off, wrong-4-(base+off))
        assert differences(bad)
        rejected += 1
for j in range(len(placed)):
    bad = placed.copy()
    bad[j] ^= 1
    assert differences(bad) == {j}
print(json.dumps(dict(placed_equal=len(placed), before_equal=len(code)-len(differences(code)),
                      masks=0, wrong_destinations=rejected, byte_controls=len(placed)), sort_keys=True))
Path("work/i3908/spot-placed.bin").write_bytes(placed)
