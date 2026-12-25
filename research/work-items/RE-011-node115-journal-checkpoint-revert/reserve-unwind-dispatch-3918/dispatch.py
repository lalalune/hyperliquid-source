"""Compare the actual linked Rust personality reached from reserve rollback."""
import io
import struct
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "reserve-personality-3918"))
from binding import check as binding, data, ENTRY, run, v

TABLES = {0x948cc0: 6, 0x948cd8: 13, 0x948d0c: 13, 0x948d40: 5}
VT = (0x64c3a88, 0x64c3ab8)
HELPERS = [(0x5c824f0, 0x5c81930), (0x5c82500, 0x5c81940)]
NAMES = ["GetLanguageSpecificData", "GetIPInfo", "GetRegionStart", "SetGR", "SetIP"]
IMPORTS = {0x64eca58 + 8*i: name for i, name in enumerate(NAMES)}
IMPORTS.update({0x64ec6b8: "GetTextRelBase", 0x64ec6c0: "GetDataRelBase"})


def decode(raw, start):
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    cs.detail = True
    offsets, refs = set(), {}
    for ins in cs.disasm(raw, start):
        offsets.add(ins.address - start)
        for op in ins.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                v.require(ins.disp_size == 4 and ins.disp_offset + 4 == ins.size, "disp32")
                refs[ins.address - start + ins.disp_offset] = ins.address + ins.size + ins.disp
    v.require(ins.address + ins.size == start + len(raw), "partial decode")
    return offsets, refs


def compare(a, b, x, y):
    bounds, fields = decode(a, x)
    other, refs = decode(b, y)
    v.require(bounds == other and fields.keys() == refs.keys(), "instruction layout")
    rebound = bytearray(b)
    for off, addr in fields.items():
        struct.pack_into("<i", rebound, off, addr - x - off - 4)
    v.require(rebound == a, "non-reference mismatch")
    return dict(target=hex(x), linked=hex(y), target_raw=a.hex(), linked_raw=b.hex(),
                raw_equal=sum(i == j for i, j in zip(a, b)), length=len(a),
                references=[[off, hex(addr), hex(refs[off])] for off, addr in fields.items()])


def switches(raw, address, start, bounds):
    dest = [address + val - start for val, in struct.iter_unpack("<i", raw)]
    v.require(set(dest) <= bounds, "jump outside instruction boundaries")
    return dest


def check(t, path):
    chain = binding(t, path)
    start = int(chain["linked"]["chain"][-1], 16)
    elf = ELFFile(io.BytesIO((path / "release" / v.BIN).read_bytes()))
    symbols = {s["st_value"]: s for s in elf.get_section_by_name(".symtab").iter_symbols()
               if s["st_info"]["type"] == "STT_FUNC"}
    dyn = elf.get_section_by_name(".dynsym")
    imports, relative = {}, {}
    for r in elf.get_section_by_name(".rela.dyn").iter_relocations():
        if r["r_info_type"] == 6:
            imports[r["r_offset"]] = (6, dyn.get_symbol(r["r_info_sym"]).name)
        if r["r_info_type"] == 8:
            relative[r["r_offset"]] = r["r_addend"]
    native = t.body(ENTRY)
    bounds, _ = decode(native, ENTRY)
    main = compare(native, data(elf, ".text", start, len(native)), ENTRY, start)
    mapping = {int(x, 16): int(y, 16) for _, x, y in main["references"]}
    v.require(len(mapping) == len(main["references"]) == 13, "operand count")
    tables, callbacks, helpers = [], [], []
    for x, count in TABLES.items():
        y = mapping[x]
        a = t.read(".rodata", x, count*4)
        b = data(elf, ".rodata", y, count*4)
        dest = switches(a, x, ENTRY, bounds)
        v.require(dest == switches(b, y, start, bounds), "dispatch")
        swapped = bytearray(a)
        alt = next(i for i, d in enumerate(dest) if d != dest[0])
        swapped[:4] = a[alt*4:alt*4+4]
        wrong = switches(swapped, x, ENTRY, bounds)
        v.require(wrong != dest, "valid redirect")
        tables.append(dict(target=hex(x), linked=hex(y), a=a.hex(), b=b.hex(),
                           offsets=dest, rejected_first=wrong[0]))
    values = t.read(".rodata", 0x94a8c8, 20)
    v.require(values == data(elf, ".rodata", mapping[0x94a8c8], 20) and
              struct.unpack("<5I", values) == (8, 8, 6, 6, 3), "return codes")
    for x, pair in zip(VT, HELPERS):
        y = mapping[x]
        raw = t.read(".data.rel.ro", x, 48)
        v.require(raw == data(elf, ".data.rel.ro", y, 48), "callback layout")
        for base, rel in ((x, t.relative), (y, relative)):
            v.require([i for i in range(48) if base+i in rel] == [24, 32, 40], "writers")
            v.require(rel[base+32] == rel[base+40], "method alias")
        callbacks.append(dict(target=hex(x), linked=hex(y), raw=raw.hex()))
        for off, fn in zip((24, 32), pair):
            addr = relative[y+off]
            sym = symbols[addr]
            v.require(t.relative[x+off] == fn and "find_eh_action" in sym.name and
                      sym["st_size"] == len(t.body(fn)) == 12, "callback")
            row = compare(t.body(fn), data(elf, ".text", addr, 12), fn, addr)
            (field, slot, local), = row["references"]
            v.require(field == 8 and mapping.setdefault(int(slot, 16), int(local, 16))
                      == int(local, 16), "tail")
            helpers.append(dict(row, symbol=sym.name))
    writers = []
    for slot, name in IMPORTS.items():
        expected = (6, "_Unwind_" + name)
        v.require(t.imports[slot] == imports[mapping[slot]] == expected, "import")
        writers.append([hex(slot), hex(mapping[slot]), expected])
    v.require(set(mapping) == set(IMPORTS) | set(TABLES) | set(VT) | {0x94a8c8, 0x64e0588}, "coverage")
    panic = relative[mapping[0x64e0588]]
    v.require(t.relative[0x64e0588] == 0x1680e23 and "panic_cannot_unwind" in symbols[panic].name
              and symbols[panic]["st_size"] == len(t.body(0x1680e23)) == 20, "panic edge")
    # Exchanging the two structurally identical method tables passes raw data checks.
    v.require(callbacks[0]["raw"] == callbacks[1]["raw"], "expected alias")
    tails = [int(helpers[i]["references"][0][2], 16) for i in (1, 3)]
    v.require(imports[tails[0]] != imports[tails[1]], "swapped callbacks indistinguishable")
    return dict(main=main, tables=tables, return_codes=values.hex(), callbacks=callbacks,
                helpers=helpers, imports=writers, rejected_swap=[imports[k] for k in reversed(tails)],
                panic=[hex(0x1680e23), hex(panic), symbols[panic].name])


if __name__ == "__main__":
    run(check)
