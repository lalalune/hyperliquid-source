"""Static block store ownership comparison. Use the adjacent transaction decoder."""
import hashlib
import io
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

lib = runpy.run_path(str(Path(__file__).parent.parent / "rpc-tx-release/replay.py"))
get, body = lib["get"], lib["body"]
source = Path("research/work-items/RE-008-node115-consensus-writer-depth/cleanup.rs")
digest = hashlib.sha256(source.read_bytes()).hexdigest()
assert digest == "6688e2eb81dc5947258d7644384dec30d164dc25554814a5ef661ba1a995760f"
print(source, digest)
ins = lib["caller"](0x57e6d40, 0x57e70f4, [
    (0x57e6d75, 0x57e6d87, 0x57e70c3, 0),
    (0x57e6d87, 0x57e70a8, 0, 0),
    (0x57e70a8, 0x57e70c1, 0x57e70d6, 0),
    (0x57e70c6, 0x57e70ce, 0x57e70d0, 1),
    (0x57e70d9, 0x57e70e6, 0x57e70ee, 1),
    (0x57e70e6, 0x57e70f4, 0, 0)])
for pc, to in [(0x57e6d82, 0x4dcae10), (0x57e70c9, 0x57e5570),
               (0x57e70e1, 0x4dfd240), (0x57e6edf, 0x57e26f0),
               (0x57e6fd3, 0x57e26f0), (0x57e70e9, 0x63f0a50)]:
    assert ins[pc].mnemonic == "call" and int(ins[pc].op_str, 16) == to
for pc in [0x57e6d51, 0x57e6d9d, 0x57e6da5, 0x57e6daa, 0x57e6dad,
           0x57e6e62, 0x57e70c6, 0x57e70d9]:
    print(hex(pc), ins[pc].mnemonic, ins[pc].op_str)
assert get(0x9171a2, 20) == b"Out of bounds access"
for slot, to in [(0x64df4a0, 0x635de30), (0x64df4c0, 0x1680cab)]:
    lib["relative"](slot, to)
assert lib["slots"][0x64df508][:2] == (7 << 32 | 6, 0)
dyn = ELFFile(io.BytesIO(lib["data"])).get_section_by_name(".dynsym")
assert dyn.get_symbol(7).name == "memcpy"
print("memcpy", hex(0x64df508), get(0x9171a2, 20))

units = {}
for unit in (1, 2, 3):
    path, = sorted(Path("work/i3922/block").glob(f"cleanup.cleanup.*-cgu.{unit}.rcgu.o"))
    obj = ELFFile(io.BytesIO(path.read_bytes()))
    units[unit] = obj


def extract(unit, token, size):
    obj = units[unit]
    sym, = [s for s in obj.get_section_by_name(".symtab").iter_symbols()
            if s["st_info"]["type"] == "STT_FUNC" and s["st_size"] == size
            and token in s.name]
    sec = obj.get_section(sym["st_shndx"])
    assert sym["st_value"] == 0 and sec.data_size == size
    print("CGU", unit, sym.name, size)
    rel = obj.get_section_by_name(".rela"+sec.name)
    table = obj.get_section(rel["sh_link"])
    edges = []
    for x in rel.iter_relocations():
        dest = table.get_symbol(x["r_info_sym"])
        name = dest.name or obj.get_section(dest["st_shndx"]).name
        edges.append((x["r_offset"], x["r_info_type"], name, x["r_addend"]))
    return sym.name, sec.data(), edges


# Associate each object symbol with its own target, including local duplicates.
tree = extract(1, "BTreeMap", 849)
iterator = extract(1, "dying_next", 938)
common = {
    tree[0]: (4, 0x524e570), iterator[0]: (4, 0x51dda90),
    "_rjem_sdallocx": (9, 0x64df4a0), "_Unwind_Resume": (4, 0x63f0a50),
    "_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup": (9, 0x64df4c0),
}
raw_equal = total = 0
for unit, root, parent, length, opt, rows in [
        (2, 0x57e5570, 0x57e26f0, 443, 0x57e4ba0, 0x57dacb0),
        (3, 0x4dfd240, 0x4df7f70, 659, 0x4dfac10, 0x4dee0c0)]:
    block = extract(2, "cleanup..Block$", 44)
    chain = [(block, root), (extract(unit, "cleanup..Parent$", length), parent),
             (extract(unit, "Option$LT$cleanup..Qc", 187), opt),
             (extract(unit, "cleanup..Rows", 39), rows)]
    if unit == 2:
        chain.append((extract(unit, "cleanup..Timeout$", 272), 0x57e1d60))
    bindings = common | {".text."+s[0]: (4, va) for s, va in chain}
    for (name, raw, edges), va in chain:
        expected = []
        for off, kind, symbol, add in edges:
            typ, dest = bindings[symbol]
            assert kind == typ
            expected.append((off, typ, symbol, -4, dest))
        lib["compare"]((raw, edges), va, va+len(raw), expected)
        raw_equal += sum(a == b for a, b in zip(raw, get(va, len(raw))))
        total += len(raw)
    other = 0x4df7f70 if unit == 2 else 0x57e26f0
    assert get(root+40, 4) != struct.pack("<i", other-root-44)
    print("wrong parent rejected", hex(other))
print("nine complete FDEs", raw_equal, "raw", total, "placed")

# Preserve both deeper comparisons. No placement claim for unequal instructions.
for (name, raw, edges), va in [(iterator, 0x51dda90), (tree, 0x524e570)]:
    _, target = body(va, va+len(raw))
    print("unmatched", name, raw.hex(), edges)
    fields = {i for k, _, _, _ in edges for i in range(k, k+4)}
    diff = [i for i, (x, y) in enumerate(zip(raw, target)) if x != y]
    other = [i for i in diff if i not in fields]
    assert other
    print("raw equal", len(raw)-len(diff), "outside source fields differ", len(other), other)
