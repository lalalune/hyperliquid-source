"""Compare post-ThinLTO journal data against #115. Never runs either ELF."""
import io
import json
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import verify as v

ENTRY = 0x5BE3400
KEY = "journal_entry_revert"


def read_image(path, ref):
    objects = sorted((Path(path) / "release/deps").glob(v.BIN + "-*.o"))
    fn = v.functions(objects, v.NEEDLES[KEY])
    v.require(fn["hex"] == ref["hex"] and v.bare(fn["relocations"]) == v.bare(ref["relocations"]),
              "build differs from parent object")
    elf = ELFFile(io.BytesIO((Path(path) / "release" / v.BIN).read_bytes()))
    syms = elf.get_section_by_name(".symtab").get_symbol_by_name(fn["symbol"])
    sym, = syms
    v.require(sym["st_size"] == 1865, "linked size")
    return elf, sym["st_value"], fn


def data(elf, section, va, n):
    s = elf.get_section_by_name(section)
    i = va - s["sh_addr"]
    v.require(0 <= i <= s["sh_size"] - n, "outside " + section)
    return s.data()[i:i+n]


def rel(body, start, field):
    return start + field["offset"] + struct.unpack_from("<i", body, field["offset"])[0] - field["addend"]


def targets(table, addr, start):
    return [addr + off - start for off in struct.unpack("<12i", table)]


def location(read, pointers, addr):
    record = read(".data.rel.ro", addr, 24)
    _, size, line, column = struct.unpack("<QQII", record)
    path = read(".rodata", pointers[addr], size)
    v.require(path.endswith(b"/src/journaled_state/entry.rs"), "unexpected source path")
    return dict(record=record.hex(), path_sha256=v.sha(path), line=line, column=column)


def compare(t, directory):
    ref = json.loads((HERE.parent / "object.json").read_text(encoding="utf-8"))["functions"][KEY]
    elf, start, fn = read_image(directory, ref)
    ptrs = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
            if r["r_info_type"] == 8}
    native = t.body(ENTRY)
    linked = data(elf, ".text", start, len(native))
    code = bytes.fromhex(fn["hex"])
    fields = {r["offset"]: r for r in fn["relocations"]}
    comparisons = []
    for body in (native, linked):
        result = v.compare_tls(code, body, fn["relocations"])
        comparisons.append(result)
        v.require(not result["unmasked_difference_offsets"], "body differs")
    a = rel(native, ENTRY, fields[26])
    b = rel(linked, start, fields[26])
    table = t.read(".rodata", a, 48)
    rebuilt = data(elf, ".rodata", b, 48)
    offsets = targets(rebuilt, b, start)
    v.require(targets(table, a, ENTRY) == offsets and len(set(offsets)) == 12, "dispatch mismatch")
    md = v.capstone.Cs(v.capstone.CS_ARCH_X86, v.capstone.CS_MODE_64)
    insns = {i.address: i for i in md.disasm(native, ENTRY)}
    arms = []
    for tag, off in enumerate(offsets):
        i = insns[ENTRY + off]
        arms.append(dict(tag=tag, va=hex(i.address), offset=off, first=i.bytes.hex(),
                         instruction=i.mnemonic + " " + i.op_str))
        changed = bytearray(table)
        changed[tag*4] ^= 1
        v.require(targets(changed, a, ENTRY) != offsets, "dispatch control")
    locations = []
    for off, field in fields.items():
        if field["kind"] != 2 or off in (26, 129, 141, 1114, 1126):
            continue
        va = rel(native, ENTRY, field)
        x = location(t.read, t.relative, va)
        y = location(lambda *args: data(elf, *args), ptrs, rel(linked, start, field))
        v.require(x["record"][32:] == y["record"][32:], "location mismatch")
        swapped = y["column"], y["line"]
        v.require((x["line"], x["column"]) != swapped, "swapped location accepted")
        locations.append(dict(field=off, va=hex(va), target=x, source=y))
    v.require(len(locations) == 15, "location count")
    constants = []
    for off in (129, 141):
        va = rel(native, ENTRY, fields[off])
        const = t.read(".rodata", va, 32)
        v.require(const == data(elf, ".rodata", rel(linked, start, fields[off]), 32), "constant")
        constants.append(dict(field=off, va=hex(va), raw=const.hex()))
    return dict(target=v.TARGET_SHA, fde=[hex(ENTRY), hex(t.fde(ENTRY))], source=v.sha(code),
                native=v.sha(native), comparisons=comparisons, dispatch_code=native[:39].hex(), linked=v.sha(linked), linked_va=hex(start),
                table_va=hex(a), table=table.hex(), source_table_va=hex(b), source_table=rebuilt.hex(),
                arms=arms, locations=locations, constants=constants, dispatch_corruptions_detected=12)


if __name__ == "__main__":
    v.require(len({Path(d).resolve() for d in sys.argv[1:]}) == 2, "two build roots required")
    target = v.Target()
    v.require(target.relative[0x64E6D68] == ENTRY, "checkpoint slot")
    first, second = (compare(target, directory) for directory in sys.argv[1:])
    v.require(first == second, "two builds disagree")
    print(json.dumps(first, indent=2))
