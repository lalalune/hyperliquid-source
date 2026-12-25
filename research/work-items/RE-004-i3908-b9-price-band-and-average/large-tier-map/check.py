"""RE-004 #3908. Follow compiled conversion to the large tier-map constructor."""
from pathlib import Path
import struct
import subprocess
import sys

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / "average-placement"))
from compare import bounds, dyn, elf, extract, im, md, witness

base = Path("work/i3908/largemap")
slots = {
    0x64df480: (0x6355830, "_rjem_malloc"),
    0x64df490: (0x141e251, "handle_alloc_error"),
    0x64df498: (0x141e264, "handle_error"),
    0x64df4a0: (0x635de30, "_rjem_sdallocx"),
    0x64e9120: (0x36eac80, "driftsort_main"),
    0x64e93b0: (0x36fb630, "driftsort_main"),
}
direct = {
    0x3d9a120: "dedup_by", 0x387b360: "BTreeMap", 0x4565590: "shrink_to",
    0x4370370: "insertion_sort_shift_left", 0x63f0a50: "_Unwind_Resume",
    0x3d7be90: "SpecFromIter", 0x3564290: "bulk_push", 0x3e3c720: "drift4sort",
}
for addr, (dest, key) in slots.items():
    assert dyn[addr][:2] == (8, dest)
    print("RELATIVE", hex(addr), hex(dest), key)
assert im.get(0x63f0a50, 6).hex() == "ff2522d70f00"
assert 0x63f0a56 + 0xfd722 == 0x64ee178
table = subprocess.check_output(["readelf", "-rW", "artifacts/node/115/hl-node"], text=True)
line, = [s for s in table.splitlines() if s.startswith("00000000064ee178 ")]
assert "JUMP_SLOT" in line and "_Unwind_Resume@" in line
print(line)
assert witness(0x38dfd1a, "call") == 0x3cc5bd0
assert witness(0x3cc5c39, "call") == 0x387b360
assert witness(0x387b4b2, "call") == 0x64e93b0


def definitions(run):
    deps = base/f"build{run}/x86_64-unknown-linux-gnu/release/deps"
    result = {}
    for obj in sorted(deps.glob("hl_i3908_b9_bin-*hl_i3908_b9_l1*.o")):
        for s in elf.sections(obj.read_bytes()):
            if s["name"].startswith(".text."):
                result.setdefault(s["name"][6:], []).append(obj)
    return result


def read(index, name):
    obj, = index[name]
    print("unit", elf.sha(obj.read_bytes()), name)
    return extract(obj, name, None)


def place(va, body, refs):
    end = va + len(body)
    assert (va, end) in bounds
    target = im.get(va, len(body))
    print("FDE", hex(va), hex(end), len(body))
    print("target", elf.sha(target), target.hex())
    print("object", elf.sha(body), body.hex())
    fields = {}
    for i in md.disasm(target, va):
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or "-")
        if i.mnemonic == "call":
            if i.imm_size == 4:
                fields[i.address-va+i.imm_offset] = (4, i.operands[0].imm)
            else:
                assert i.disp_size == 4 and "rip" in i.op_str
                fields[i.address-va+i.disp_offset] = (9, i.address+i.size+i.disp)
    assert i.address+i.size == end
    placed = bytearray(body)
    links = {}
    for off, kind, add, sym, sec, _ in refs:
        expected, addr = fields.pop(off)
        assert kind == expected and add == -4 and body[off:off+4] == bytes(4)
        dest, key = slots[addr] if kind == 9 else (addr, direct[addr])
        name = sym or sec.removeprefix(".text.")
        assert key in name
        assert links.setdefault(dest, name) == name
        print("RELA", off, kind, add, name, hex(addr), hex(dest))
        struct.pack_into("<i", placed, off, addr+add-va-off)
        assert target[off:off+4] != struct.pack("<i", addr+1+add-va-off)
    assert not fields
    print("placed", elf.sha(placed), placed.hex())
    assert placed == target
    for j in range(len(body)):
        bad = placed.copy()
        bad[j] ^= 1
        assert bad != target
    print("raw", sum(x == y for x, y in zip(target, body)), "placed", len(body),
          "byte flips", len(body), "shifted fields", len(refs))
    return links


if __name__ == "__main__":
    builds = [definitions(n) for n in (1, 2)]
    name, = [k for k in builds[0] if "storage7convert17" in k]
    rows = {0x3cc5bd0: name}
    for va in (0x3cc5bd0, 0x387b360, 0x36fb630):
        a, b = [read(index, rows[va]) for index in builds]
        assert a == b
        links = place(va, *a)
        if va == 0x3cc5bd0:
            assert a[0][62:66].hex() == "4883fa40"
        if va == 0x387b360:
            assert a[0][277:281].hex() == "4983ff15"
            assert links[0x36fb630] != rows[0x36eac80]
            assert dyn[0x64e93b0] != dyn[0x64e9120]
        rows.update(links)
