"""Compare the caller and its actual local definition in one ThinLTO object."""
from pathlib import Path
import struct
import sys

root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(root / "average-placement"))
from compare import bounds, callee, dyn, elf, extract, im, md, metadata, witness

state = dyn[callee(witness(0x447228a, "call"), True)][1]
default = callee(witness(0x4204f5f, "call"))
assert state == 0x42051d0 and default == 0x420adb0
search = callee(witness(0x446b9b7, "call"))
tiers = callee(witness(0x446ba32, "call"), True)
unwrap = callee(witness(0x42051c4, "call"), True)
suffix, location = metadata(0x42051bd)
assert dyn[tiers][1] == 0x3c43150


def read(run):
    base = Path(f"work/i3908/state/build{run}/x86_64-unknown-linux-gnu/release/deps")
    prefix = b".rela.text._ZN14hl_i3908_b9_l18leverage19asset_state_42051d017h"
    obj, = [p for p in base.glob("hl_i3908_b9_bin-*.o") if prefix in p.read_bytes()]
    data = obj.read_bytes()
    print("build", run, elf.sha(data))
    result = []
    for key in ("asset_state_42051d0", "default_leverage_420adb0"):
        name, = [s["name"] for s in elf.sections(data)
                 if s["name"].startswith(".text.") and key in s["name"]]
        print(name)
        result.append((name, *extract(obj, name[6:], None)))
    return result


caller, helper = read(1)
assert [caller, helper] == read(2)
assert caller[2][1][4] == helper[0]
for start, stop, record, expected in [
    (default, 0x420af49, helper, [(94, 9, tiers), (399, 2, location), (405, 9, unwrap)]),
    (state, 0x420536a, caller, [(188, 4, search), (249, 4, default),
                               (400, 2, location), (406, 9, unwrap)]),
]:
    _, body, refs = record
    assert (start, stop) in bounds and len(body) == stop-start
    print("compiler", elf.sha(body), body.hex())
    fields = {}
    for i in md.disasm(body, start):
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or "-")
        if i.mnemonic == "call" or "rip" in i.op_str:
            kind = 4 if i.imm_size == 4 else 9 if i.mnemonic == "call" else 2
            assert (i.imm_offset if kind == 4 else i.disp_offset) == i.size-4
            fields[i.address+i.size-start-4] = kind
    assert i.address+i.size == stop
    assert fields == {off: k for off, k, _ in expected}
    placed = bytearray(body)
    for ref, (off, k, addr) in zip(refs, expected, strict=True):
        o, kind, add, name, section, data = ref
        assert (o, kind, add) == (off, k, -4) and body[o:o+4] == bytes(4)
        if addr == location:
            assert data == bytes(8)+suffix
        else:
            key = {search: "smallmap6search", default: "default_leverage_420adb0",
                   tiers: "leverage5tiers", unwrap: "unwrap_failed"}[addr]
            assert key in (name or section)
        struct.pack_into("<i", placed, o, addr+add-start-o)
        print("RELA", o, k, add, name or section, hex(addr), placed[o:o+4].hex())
    target = im.get(start, len(body))
    print("placed", elf.sha(placed), placed.hex())
    print("target", hex(start), hex(stop), elf.sha(target), target.hex())
    assert placed == target
    for j in range(len(body)):
        bad = placed.copy()
        bad[j] ^= 1
        assert bad != target
    for o, k, addr in expected:
        bad = placed.copy()
        struct.pack_into("<i", bad, o, addr+8-4-start-o)
        assert bad != target
    print("raw", sum(a == b for a, b in zip(body, target)), "placed", len(body),
          "masks 0 byte_controls", len(body), "destination_controls", len(expected))
