"""Join the b9 resolver to its actual two method sections and place both."""
from pathlib import Path
import struct
import subprocess
import sys

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / "average-placement"))
from compare import bounds, callee, dyn, elf, extract, im, md, witness

table = witness(0x3c432bb, "lea")
assert table == 0x646ea10
driver = callee(witness(0x3c432d9, "call"), True)
assert dyn[driver][:2] == (8, 0x5c87d50)
for addr, code in [(0x5c87d61, "48894db0"), (0x5c87e40, "488b45b0ff5020")]:
    assert im.get(addr, len(code)//2).hex() == code
    print("dispatch", hex(addr), code)
assert (0x5c87d50, 0x5c87f6c) in bounds
once = im.get(0x44e31f, 76)
assert once.endswith(b"library/std/src/sync/once.rs")
assert dyn[0x646ea78][:2] == (8, 0x44e31f)
assert dyn[0x64df830][:2] == (8, 0x1680c10)
assert dyn[0x64dffd0][:2] == (8, 0x5c9d1a0)


def relocs(path):
    return subprocess.check_output(["readelf", "-rW", path], text=True)


print(subprocess.check_output(["readelf", "--version"], text=True).splitlines()[0])
imp, = [line for line in relocs("artifacts/node/115/hl-node").splitlines()
        if line.startswith("00000000064df508 ")]
print(imp)
assert "R_X86_64_GLOB_DAT" in imp and "memcpy@GLIBC_2.14" in imp


def methods(n):
    deps = Path(f"work/i3908/joint/build{n}/x86_64-unknown-linux-gnu/release/deps")
    obj, = [p for p in sorted(deps.glob("hl_i3908_b9_bin-*hl_i3908_b9_l1*.o"))
            if b".rela.text._ZN14hl_i3908_b9_l19perp_meta5tiers17" in p.read_bytes()]
    data = obj.read_bytes()
    print("build", n, elf.sha(data))
    resolver, = [s["name"][6:] for s in elf.sections(data)
                 if s["name"].startswith(".text.") and "perp_meta5tiers17" in s["name"]]
    body, refs = extract(obj, resolver, once)
    off, kind, add, _, section, vt = refs[5]
    assert (off, kind, add) == (366, 2, -4) and len(body) == 420
    assert vt == im.get(table, 40) == struct.pack("<5Q", 0, 8, 8, 0, 0)
    print("vtable", section, vt.hex())
    rec = relocs(obj).split("Relocation section '.rela"+section+"'")
    assert len(rec) == 2
    lines = rec[1].split("\n\n")[0].splitlines()[2:]
    result = []
    for line, offset, key in zip(lines, (24, 32), ("vtable.shim", "call_once_force"), strict=True):
        print(line)
        loc, _, typ, val, sym, sign, bias = line.split()
        assert (int(loc, 16), typ, int(val, 16), sign, bias) == (offset, "R_X86_64_64", 0, "+", "0")
        assert sym.startswith(".text.") and key in sym
        result.append((offset, sym, *extract(obj, sym[6:], once)))
    return result


records = methods(1)
assert records == methods(2)
assert records[0][2] == records[1][2]
addresses = (0x38df550, 0x38db280)
for (slot, sym, body, refs), va in zip(records, addresses, strict=True):
    assert dyn[table+slot][:2] == (8, va)
    assert (va, va+115) in bounds and len(body) == 115
    print("slot", hex(table+slot), hex(va), sym)
    print("object", elf.sha(body), body.hex())
    placed = bytearray(body)
    fields = {}
    for i in md.disasm(im.get(va, 115), va):
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or "-")
        if "rip" in i.op_str:
            assert i.disp_size == 4
            fields[i.address+i.disp_offset-va] = (i.address+i.size+i.disp, i.mnemonic)
    assert i.address+i.size == va+115
    mapping = [(0x64df508, "memcpy"), (0x646ea78, None),
               (0x64df830, "unwrap_failed"), (0x64dffd0, "panic_poisoned")]
    for ref, (addr, name) in zip(refs, mapping, strict=True):
        off, kind, add, symbol, sec, data = ref
        assert fields.pop(off) == (addr, "call" if name else "lea")
        assert add == -4 and body[off:off+4] == bytes(4)
        if name:
            assert kind == 9 and name in symbol
        else:
            assert kind == 2 and data == im.get(addr, 24)
        print("RELA", off, kind, add, symbol or sec, hex(addr))
        struct.pack_into("<i", placed, off, addr+add-va-off)
    assert not fields
    target = im.get(va, 115)
    print("target", elf.sha(target), target.hex())
    print("placed", elf.sha(placed), placed.hex())
    assert placed == target
    for j in range(115):
        bad = placed.copy()
        bad[j] ^= 1
        assert bad != target
    for off, *_ in refs:
        bad = placed.copy()
        bad[off] ^= 8
        assert bad != target
    assert dyn[table+56-slot][1] != va
    print("raw", sum(a == b for a, b in zip(body, target)), "placed 115 masks 0",
          "byte_controls 115 displacement_controls 4 swapped_slot rejected")
