"""Match the complete resolver, its deque specialization and the b9 callers."""
from pathlib import Path
import struct
import sys

root = Path("research/work-items/RE-004-i3908-b9-price-band-and-average")
sys.path.insert(0, str(root / "average-placement"))
from compare import bounds, callee, dyn, elf, extract, im, md, metadata, witness

slot = callee(witness(0x446ba32, "call"), True)
assert dyn[slot][1] == 0x3c43150 and witness(0x420ae0c, "call") == slot
assert im.get(0x420ae04, 5).hex() == "488d7c2408"
assert im.get(0x420ae12, 5).hex() == "488b542418"
suffix, info = metadata(0x42051bd)
assert dyn[0x64df9f0][:2] == (8, 0x5c87d50)
assert dyn[0x64df830][:2] == (8, 0x1680c10)
once = im.get(dyn[0x646ea38][1], 76)
assert once.endswith(b"library/std/src/sync/once.rs")
assert im.get(dyn[0x64768c0][1], 19) == b"l1/src/perp_meta.rs"
assert callee(witness(0x4204f5f, "call")) == 0x420adb0
assert dyn[callee(witness(0x447228a, "call"), True)][1] == 0x42051d0
search = callee(witness(0x446b9b7, "call"))


def read(run):
    base = Path(f"work/i3908/joint/build{run}/x86_64-unknown-linux-gnu/release/deps")
    sections = {}
    for p in sorted(base.glob("hl_i3908_b9_bin-*hl_i3908_b9_l1*.o")):
        data = p.read_bytes()
        for s in elf.sections(data):
            if s["name"].startswith(".text."):
                sections[s["name"][6:]] = (p, s)

    def get(key):
        sym, = [s for s in sections if key in s]
        obj, section = sections[sym]
        print(run, sym, elf.sha(obj.read_bytes()))
        if "binary_search_by" in sym:
            data = obj.read_bytes()
            assert not any(s["name"] == ".rela.text."+sym for s in elf.sections(data))
            return sym, data[section["offset"]:][:section["size"]], []
        return sym, *extract(obj, sym, once)

    state = get("asset_state_42051d0")
    default = get("default_leverage_420adb0")
    resolver = get("perp_meta5tiers17")
    assert state[2][1][4] == ".text."+default[0]
    assert default[2][0][3] == resolver[0]
    sym = resolver[2][2][3]
    print("direct", sym)
    assert "binary_search_by" in sym
    return state, default, resolver, get(sym)


state, default, resolver, deque = read(1)
assert (state, default, resolver, deque) == read(2)
# Linked placements from RE-007-node115-margin-resolver and sibling state-tier-placement.
array = 0x64fb8f0
unwrap = 0x64df830
for start, end, record, destinations in [
    (0x42051d0, 0x420536a, state, [search, 0x420adb0, info, unwrap]),
    (0x420adb0, 0x420af49, default, [slot, info, unwrap]),
    (0x3c43150, 0x3c432f4, resolver, [array, array, 0x4556c50, array, array,
                                    0x646ea10, 0x646ea38, 0x64df9f0, 0x64768c0, unwrap]),
    (0x4556c50, 0x4556d6b, deque, []),
]:
    name, body, refs = record
    print("object", name, len(body), elf.sha(body), body.hex())
    assert (start, end) in bounds and len(body) == end-start
    fields = {}
    for i in md.disasm(body, start):
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or "-")
        if i.mnemonic == "call" or "rip" in i.op_str:
            kind = 4 if i.imm_size == 4 else 9 if i.mnemonic == "call" else 2
            assert (i.imm_offset if kind == 4 else i.disp_offset) == i.size-4
            fields[i.address+i.size-start-4] = kind
    assert i.address+i.size == end
    placed = bytearray(body)
    for ref, address in zip(refs, destinations, strict=True):
        off, kind, add, symbol, sec, data = ref
        print("RELA", off, kind, add, symbol or sec, hex(address), data[:40].hex() or "-")
        assert fields.pop(off) == kind and body[off:off+4] == bytes(4)
        assert add == (8188 if address == array and off in (27, 359) else -4)
        if address in (info, 0x64768c0, 0x646ea38, 0x646ea10):
            assert data == im.get(address, 40 if address == 0x646ea10 else 24)
        else:
            key = {array: "DEFAULTS", unwrap: "unwrap_failed", search: "smallmap6search",
                   0x64df9f0: "Once4call", 0x4556c50: deque[0], slot: resolver[0],
                   0x420adb0: default[0]}[address]
            assert key in (symbol or sec)
        struct.pack_into("<i", placed, off, address+add-start-off)
    assert not fields
    target = im.get(start, len(body))
    print("target", hex(start), hex(end), elf.sha(target), target.hex())
    print("placed", elf.sha(placed), placed.hex())
    assert target == placed
    for j in range(len(body)):
        bad = placed.copy()
        bad[j] ^= 1
        assert bad != target
    for off, *_ in refs:
        bad = placed.copy()
        bad[off] ^= 8
        assert bad != target
    print("raw", sum(a == b for a, b in zip(body, target)), "placed", len(body),
          "masks 0 byte_controls", len(body), "destination_controls", len(refs))
