"""RE-004 tier-map call cycles, bulk load and source locations."""
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "large-tier-map"))
import check as c

builds = [c.definitions(i) for i in (1, 2)]
parents = Path("work/i3908/parents.log").read_text().splitlines()
names = {}
for line in parents:
    if line.startswith("RELA "):
        fields = line.split()
        dst = int(fields[-1], 16)
        if dst in (0x3564290, 0x429b020, 0x42de850, 0x3e08630, 0x3e3c720):
            assert names.setdefault(dst, fields[4]) == fields[4]
assert c.witness(0x387b41d, "call") == 0x3564290
imports = {0x64df508: "memcpy@GLIBC_2.14", 0x64df568: "memmove@GLIBC_2.2.5"}
for addr, version in imports.items():
    line, = [r for r in c.table.splitlines() if r.startswith(f"{addr:016x} ")]
    assert "GLOB_DAT" in line and version + " + 0" in line
    print(line)
c.slots.update({
    0x64df730: (0x1680e60, "panicking5panic"),
    0x64df830: (0x1680c10, "unwrap_failed"),
    0x64df6b8: (0x1680e80, "panic_fmt"),
    0x64df570: (0x16817e0, "slice_index_fail"),
    0x64e99c0: (0x42de850, names[0x42de850]),
    0x64e9d48: (0x429b020, names[0x429b020]),
})
direct = {0x4398050: "small_sort_general_with_scratch", 0x435de30: "median3_rec",
          0x63f0a50: "_Unwind_Resume", 0x3e08630: names[0x3e08630], 0x3e3c720: names[0x3e3c720]}
paths = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/"
data = {}
aliases = {0x435de30: set(), 0x4398050: set()}
c.slots[0x64dfb58] = (0x1686060, "panic_on_ord_violation")


def verify(va, size, fallback):
    path = paths + (b"core/src/slice/sort/stable/quicksort.rs" if fallback
                    else b"alloc/src/collections/btree/node.rs")
    symbol = names[va]
    print("symbol", symbol)
    results = []
    for index in builds:
        obj, = index[symbol]
        print("unit", c.elf.sha(obj.read_bytes()))
        results.append(c.extract(obj, symbol, path))
    assert results[0] == results[1]
    body, refs = results[0]
    assert len(body) == size and (va, va + size) in c.bounds
    target = c.im.get(va, size)
    print("FDE", hex(va), hex(va + size))
    print("target", c.elf.sha(target), target.hex())
    print("object", c.elf.sha(body), body.hex())
    fields = {}
    for i in c.md.disasm(target, va):
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or "-")
        if "rip" in i.op_str:
            assert i.mnemonic in ("lea", "call") and i.disp_size == 4
            fields[i.address-va+i.disp_offset] = (2 if i.mnemonic == "lea" else 9,
                                                  i.address+i.size+i.disp)
        elif i.mnemonic == "call":
            assert i.imm_size == 4
            fields[i.address-va+i.imm_offset] = (4, i.operands[0].imm)
    assert i.address+i.size == va+size
    placed = bytearray(body)
    for off, kind, add, sym, sec, blob in refs:
        expected, addr = fields.pop(off)
        assert expected == kind and add == -4 and body[off:off+4] == bytes(4)
        label = sym or sec.removeprefix(".text.")
        print("RELA", off, kind, add, label, hex(addr))
        if kind == 2:
            if sec.startswith(".data.rel.ro."):
                assert len(blob) == 24 and blob[:8] == bytes(8)
                dest = 0x440d59 if fallback else 0x4344f8
                assert c.dyn[addr][:2] == (8, dest)
                assert struct.unpack_from("<Q", blob, 8)[0] == len(path)
                assert data.setdefault(dest, path) == path
                print("RELATIVE", hex(addr), hex(dest))
            else:
                assert sec.startswith(".rodata.") and len(blob) in (9, 25, 39, 32)
            assert data.setdefault(addr, blob) == blob
        elif kind == 9 and addr in imports:
            assert label == imports[addr].split("@")[0]
        elif kind == 9:
            dest, role = c.slots[addr]
            assert c.dyn[addr][:2] == (8, dest) and role in label
            print("RELATIVE", hex(addr), hex(dest))
            if "quicksort" in label:
                assert dest == va and label == symbol
        else:
            assert direct[addr] in label
            if fallback and addr in aliases:
                aliases[addr].add(label)
            if addr == va:
                assert label == symbol
            if "drift4sort" in label:
                assert addr == fallback and label == names[fallback]
        struct.pack_into("<i", placed, off, addr+add-va-off)
        assert target[off:off+4] != struct.pack("<i", addr+1+add-va-off)
    assert not fields and placed == target
    print("placed", c.elf.sha(placed), placed.hex())
    corrupt(placed, target)
    print("raw", sum(a == b for a, b in zip(body, target)), "placed", size,
          "flips", size, "shifted", len(refs))


def corrupt(src, expected):
    for pos in range(len(src)):
        bad = bytearray(src)
        bad[pos] ^= 1
        assert bad != expected


verify(0x42de850, 1382, 0x3e08630)
verify(0x429b020, 1382, 0x3e3c720)
verify(0x3564290, 2255, None)
assert len(data) == 12
for addr, blob in sorted(data.items()):
    actual = c.im.get(addr, len(blob))
    print("data", hex(addr), len(blob), blob.hex(), actual.hex())
    assert actual == blob
    corrupt(blob, actual)
print("unique data and flips", sum(map(len, data.values())))

for va, size in [(0x435de30, 198), (0x4398050, 1536)]:
    assert len(aliases[va]) == 2
    for index in builds:
        key, = aliases[va].intersection(index)
        assert names.setdefault(va, key) == key
        obj, = index[key]
        rows = c.subprocess.check_output(["readelf", "-Ws", obj], text=True).splitlines()
        section = c.elf.sections(obj.read_bytes())
        for alias in sorted(aliases[va]):
            row, = [r.split() for r in rows if r.endswith(" " + alias)]
            print("alias", *row)
            assert row[1:6] == ["0000000000000000", str(size), "FUNC", "GLOBAL", "HIDDEN"]
            assert section[int(row[6])]["name"] == ".text." + key
    verify(va, size, None)
