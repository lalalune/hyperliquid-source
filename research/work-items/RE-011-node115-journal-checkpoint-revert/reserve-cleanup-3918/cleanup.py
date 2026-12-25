"""Bind transient table cleanup paths in the two saved journal builds."""
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "transient-insert-3918"))
from insert import ADDRESS, STORAGE, compare, data, rel, run, v

REHASH, DROP, SCAN, FREE = 0x5be0cb0, 0x5be0fe0, 0x5be1020, 0x5be10e0
SLOT = 0x64df4a0
PATHS = {
    ADDRESS: {148: DROP, 158: REHASH, 1014: SLOT, 1071: FREE},
    STORAGE: {153: REHASH, 1014: SLOT, 1071: FREE},
    REHASH: {789: SCAN}, DROP: {50: SLOT}, SCAN: {}, FREE: {76: SLOT}
}


def check(t, path):
    _, (elf, nodes, objects) = compare(t, path)
    symbols = elf.get_section_by_name(".symtab")
    pointers = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                if r["r_info_type"] == 8}
    rows = []
    for va, targets in PATHS.items():
        start, fn = nodes[va]
        code = bytes.fromhex(fn["hex"])
        native = t.body(va)
        linked = data(elf, ".text", start, len(native))
        fields = fn["relocations"]
        for body in (native, linked):
            v.require(not v.compare_tls(code, body, fields)["unmasked_difference_offsets"], "body mismatch")
        bound = bytearray(code)
        edges = []
        for off, dest in targets.items():
            f, = [r for r in fields if r["offset"] == off]
            edge = v.decode(t, va, native, f)
            name = f["symbol"].removeprefix(".text.")
            sym, = symbols.get_symbol_by_name(name)
            addr = sym["st_value"]
            src = rel(linked, start, f)
            v.require(f["addend"] == -4 and rel(native, va, f) == dest, "wrong operand")
            if dest == SLOT:
                v.require(f["kind"] == 9 and name == "_rjem_sdallocx" and pointers[src] == addr
                          and edge["destination"] == 0x635de30, "allocator mismatch")
                other = 0x64df480
            else:
                v.require(src == addr and sym["st_size"] == len(t.body(dest)), "wrong symbol")
                if dest == DROP:
                    v.require(f["kind"] == 2 and native[off-3:off].hex() == "488d0d", "lea rcx")
                else:
                    v.require(f["kind"] == 4 and native[off-1] == 0xe8, "call")
                if dest not in nodes:
                    nodes[dest] = (addr, v.functions(objects, name))
                v.require(nodes[dest][0] == addr and nodes[dest][1]["symbol"] == name, "alias")
                other = FREE if dest != FREE else SCAN
            struct.pack_into("<i", bound, off, dest - va - off - 4)
            changed = bytearray(native)
            struct.pack_into("<i", changed, off, other - va - off - 4)
            v.require(not v.compare_tls(code, changed, fields)["unmasked_difference_offsets"], "mask control")
            v.require(rel(changed, va, f) == other != dest, "redirect survived")
            edges.append(dict(edge, linked_operand=hex(src), linked_symbol=hex(addr),
                              rejected_redirect=hex(other), changed=changed[off:off+4].hex()))
        row = dict(start=hex(va), end=hex(t.fde(va)), symbol=fn["symbol"], edges=edges)
        if va in (DROP, SCAN, FREE):
            v.require(bound == native and len(fields) == len(targets), "partial binding")
            row.update(target=native.hex(), compiler=code.hex(), linked=linked.hex(), fields=fields,
                       comparison=v.compare_tls(code, native, fields),
                       controls=v.corruption(code, fields, va, native, t))
        rows.append(row)
    for va, opcode in [(0x5be1336, "31c9"), (0x5be0cd9, "4989cc"), (0x5be0d85, "4c89642418"),
                       (0x5be0fbf, "488d7c2410"), (0x5be102e, "4c8b7708"), (0x5be1096, "41ffd6")]:
        v.require(t.read(".text", va, len(opcode)//2).hex() == opcode, "drop flow")
    return rows


if __name__ == "__main__":
    run(check)
