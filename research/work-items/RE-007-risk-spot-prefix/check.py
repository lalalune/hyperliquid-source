"""Full extent negative comparison, plus narrow tests of conversion and filtering."""
from pathlib import Path
import json
import math
import struct
import sys
import capstone as cs
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "research/work-items/RE-007-node115-risk-question-entry")
import verify as elf

VA = 0x3d5e540


def require(check, reason):
    if not check:
        raise ValueError(reason)


def compile_result(path):
    obj, = Path(path).glob("row.row.*.rcgu.o")
    body, rel = elf.functions(obj.read_bytes())["collect_rows"]
    with obj.open("rb") as f:
        binary = ELFFile(f)
        symbols = binary.get_section_by_name(".symtab")
        constants = []
        for row in rel[:8]:
            sym, = symbols.get_symbol_by_name(row["symbol"])
            data = binary.get_section(sym["st_shndx"]).data()
            pos = sym["st_value"]
            require(row["kind"] == 2 and row["addend"] == -4, "constant relocation")
            constants.append(data[pos:pos+8])
    return body, rel, constants


def shape(code, expected):
    require(len(code) == expected, "extent")
    dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    rows = list(dis.disasm(code, 0))
    require(sum(i.size for i in rows) == expected, "decoding")
    kinds = {"divsd", "mulsd", "ucomisd", "jb", "jbe", "je", "ja", "cvttsd2si", "cmovb"}
    selected = [i for i in rows if i.mnemonic in kinds]
    require(" ".join(i.mnemonic for i in selected) ==
            "je je divsd ucomisd jb ucomisd jb mulsd ucomisd je ucomisd jbe cvttsd2si cvttsd2si "
            "ucomisd cmovb ucomisd ja jb jb je je", "branch sequence")
    require(selected[4].op_str == selected[6].op_str, "ratio exit")
    require(int(selected[18].op_str, 16) < selected[2].address and
            int(selected[19].op_str, 16) > selected[19].address, "skip vs overflow")
    return len(rows), [i.address for i in selected]


def main():
    target = elf.Target()
    size = target.fde_extent(VA)
    require(size == 727 and target.fde_extent(0x3bfd3c0) == 1916, "FDE")
    require(target.read(0x3bfd4d6, 5) == b"\xe8"+struct.pack("<i", VA-0x3bfd4db), "caller")
    captured = target.read(VA, size)
    built, fields, constants = compile_result(sys.argv[1])
    require((built, fields, constants) == compile_result(sys.argv[2]), "two builds")
    require(len(fields) == 16 and "unwrap_failed" in fields[9]["symbol"], "compiler calls")
    for off in (261, 272):
        require(captured[off:off+2] == b"\x0f\x82" and
                VA+off+6+struct.unpack_from("<i", captured, off+2)[0] == 0x3d5e7bd, "ratio failure")
    require(target.read(0x3d5e7bd, 3) == bytes.fromhex("488d3d") and
            0x3d5e7c4+struct.unpack("<i", target.read(0x3d5e7c0, 4))[0] == 0x6479c20, "unwrap location")
    require(target.read(0x3d5e772, 5) == bytes.fromhex("66c7020901"), "overflow tag")
    print("node #115", elf.TARGET_SHA256)
    for code, length in ((captured, 727), (built, 718)):
        count, offsets = shape(code, length)
        print(length, elf.sha(code), count, "instructions, selected offsets", offsets)
        print(code.hex())
        invalid = [code[1:], code+b"\0"]
        for i in (4, 6, 18, 19):
            changed = bytearray(code)
            off = offsets[i]
            changed[off+(code[off] == 15)] ^= 1
            invalid.append(bytes(changed))
        for damaged in invalid:
            try:
                shape(damaged, length)
            except ValueError:
                continue
            raise ValueError("bad extent or branch accepted")
        print("rejected", len(invalid), "boundary and branch controls")
    print("object RELA", json.dumps(fields, sort_keys=True))
    addresses = [0x451210, 0x450170, 0x4590b8, 0x450170, 0x459010, 0x459360, 0x458d58, 0x459090]
    for off, addr, val in zip([78,86,98,106,114,122,133,142], addresses, constants, strict=True):
        require(VA+off+4+struct.unpack_from("<i", captured, off)[0] == addr, "RIP constant")
        require(elf.rodata(target, addr, 8) == val, "constant value")
        print("constant", off, hex(addr), val.hex())
    require([struct.unpack("<d", constants[i])[0] for i in (2,4,5,6,7)] ==
            [1.01, math.inf, 2**63, math.nextafter(2**64, 0), 2**64], "bounds")
    dyn = target.secs[".rela.dyn"]
    links = {slot: (kind, addr) for slot, kind, addr in struct.iter_unpack(
        "<QQq", elf.rodata(target, dyn["addr"], dyn["size"]))}
    for off, slot, dest in [(509,0x64df6e8,0x141e3a0), (644,0x64df830,0x1680c10),
                            (713,0x64df4a0,0x635de30)]:
        require(VA+off+6+struct.unpack_from("<i", captured, off+2)[0] == slot and
                links[slot] == (8, dest), "indirect call")
        print("GOT", hex(VA+off), hex(slot), hex(dest))
    require(elf.rodata(target, 0x46e992, 43) == b"called `Option::unwrap()` on a `None` value", "panic")
    result = dict(target_sha256=elf.TARGET_SHA256, start=VA, end=VA+size,
                  target_body_sha256=elf.sha(captured), source_body_sha256=elf.sha(built),
                  source_length=len(built), symbol="collect_rows", object_rela=fields)
    for name, data in [("records.json", (json.dumps(result, indent=2, sort_keys=True)+"\n").encode()), ("bodies.bin", built)]:
        path = Path(__file__).with_name(name)
        if sys.argv[3:] == ["--write"]:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
    print("extent mismatch, no aligned-byte credit")


if __name__ == "__main__":
    main()
