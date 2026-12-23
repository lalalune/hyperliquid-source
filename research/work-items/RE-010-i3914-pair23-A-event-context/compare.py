"""Compare the independently compiled event caller to the pinned #115 FDE."""
import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone as cs
from elftools.elf.elffile import ELFFile

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x421DC00, 0x421E171
FDE, CIE = 0x1297AFC, 0x103D604
PREFIX = 0x263  # common overlay join, after base generation and restoring a
FIELDS = [0x116, 0x1BC, 0x1DA, 0x1ED, 0x215, 0x25C]


def check(condition, why):
    if not condition:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_va(elf, addr, size):
    (offset,) = elf.address_offsets(addr, size)
    elf.stream.seek(offset)
    data = elf.stream.read(size)
    check(len(data) == size, "short read")
    return data


def target():
    with Path("artifacts/node/115/hl-node").open("rb") as f:
        h = hashlib.sha256()
        while chunk := f.read(1 << 20):
            h.update(chunk)
        check(h.hexdigest() == SHA, "node digest")
        f.seek(0)
        elf = ELFFile(f)
        # zPLR, LSDA and FDE pointers are DW_EH_PE_pcrel | DW_EH_PE_sdata4.
        cie = read_va(elf, CIE, 32)
        check(cie[8:14] == b"\x01zPLR\0" and cie[23:25] == b"\x1b\x1b", "CIE")
        fde = read_va(elf, FDE, 84)
        size, ref, offset, extent, aug_size, lsda = struct.unpack_from("<IIiIBi", fde)
        check(size == 80 and FDE + 4 - ref == CIE, "FDE to CIE")
        check(FDE + 8 + offset == START and extent == END - START, "FDE extent")
        check(aug_size == 4 and FDE + 17 + lsda == 0x332CE0, "LSDA")
        return read_va(elf, START, extent), fde


def source(path):
    with Path(path).open("rb") as f:
        elf = ELFFile(f)
        check(elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64", "architecture")
        section = elf.get_section_by_name(".text.event_context")
        (symbol,) = elf.get_section_by_name(".symtab").get_symbol_by_name("event_context")
        check(elf.get_section(symbol["st_shndx"]).name == section.name, "symbol section")
        check(symbol["st_value"] == 0 and symbol["st_size"] == section.data_size, "symbol size")
        rel = elf.get_section_by_name(".rela.text.event_context")
        check(elf.get_section(rel["sh_info"]).name == section.name, "wrong relocation section")
        symbols = elf.get_section(rel["sh_link"])
        rows = []
        for entry in rel.iter_relocations():
            sym = symbols.get_symbol(entry["r_info_sym"])
            name = sym.name or elf.get_section(sym["st_shndx"]).name
            rows.append(dict(offset=entry["r_offset"], kind=entry["r_info_type"],
                             addend=entry["r_addend"], symbol=name))
        return section.data(), rows


def decode(body):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    instructions = list(md.disasm(body, START))
    check(sum(i.size for i in instructions) == len(body), "incomplete x86 decode")
    starts = {i.address for i in instructions}
    calls = []
    for i in instructions:
        if i.group(cs.CS_GRP_JUMP):
            check(i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in starts,
                  "branch outside decoded instructions")
        if i.mnemonic != "call":
            continue
        if i.operands[0].type == cs.CS_OP_IMM:
            kind, dest = 4, i.operands[0].imm
            check(i.imm_size == 4 and i.imm_offset == i.size - 4, "direct call")
        else:
            check(i.operands[0].mem.base == cs.x86.X86_REG_RIP, "unknown call")
            kind, dest = 9, i.address + i.size + i.disp
            check(i.disp_size == 4 and i.disp_offset == i.size - 4, "indirect call")
        calls.append((i.address - START, i.address + i.size - START - 4, kind, dest))
    check(START + PREFIX in starts, "overlay join")
    return len(instructions), calls


def prefix_difference(original, built, offsets):
    check(len(original) == 1393 and len(built) == 1435, "recorded extents")
    check(offsets == FIELDS, "call relocation offsets")
    mask = {offset + i for offset in offsets for i in range(4)}
    return [i for i in range(PREFIX) if original[i] != built[i] and i not in mask]


def check_prefix(original, built, offsets):
    diff = prefix_difference(original, built, offsets)
    check(diff == [0xE2, 0xE7], "unexpected non-call differences")
    check(original[0xDF:0xEC].hex() == "4881fa347a06190f873affffff", "original mode-2 guard")
    check(built[0xDF:0xEC].hex() == "4881fa357a06190f833affffff", "rebuilt mode-2 guard")


def main():
    original, fde = target()
    built, relocs = source(sys.argv[1])
    check(source(sys.argv[2]) == (built, relocs), "compiler outputs disagree")
    original_n, original_calls = decode(original)
    source_n, source_calls = decode(built)
    check(len(original_calls) == len(source_calls) == len(relocs) == 11, "calls")
    labels = ["uint_triple", "update", "memcpy", "finalize", "_rjem_sdallocx",
              "packed", "memcpy", "memcpy", "memcpy", "_rjem_sdallocx", "_Unwind_Resume"]
    bindings = []
    for (site, _, kind, dest), (new_site, field, new_kind, _), r, name in zip(
            original_calls, source_calls, relocs, labels):
        check(new_kind == kind == r["kind"] and r["addend"] == -4, "call type")
        check(field == r["offset"] and name in r["symbol"], "call binding")
        bindings.append(dict(target_site=hex(START + site), source_offset=hex(new_site),
                             target_or_slot=hex(dest), relocation=r))
    fields = [r["offset"] for r in relocs if r["offset"] < PREFIX]
    check_prefix(original, built, fields)
    controls = []
    for label, altered, masked in [
        ("seed byte", built[:0x40] + bytes([built[0x40] ^ 1]) + built[0x41:], fields),
        ("bound byte", built[:0xE2] + bytes([built[0xE2] ^ 2]) + built[0xE3:], fields),
        ("shifted relocation", built, [fields[0] + 1] + fields[1:]),
        ("omitted relocation", built, fields[1:]),
        ("truncated body", built[:-1], fields),
    ]:
        try:
            check_prefix(original, altered, masked)
        except ValueError:
            controls.append(label)
        else:
            raise AssertionError("unexpected acceptance of " + label)
    seeds = [8, 88, 888, 8888]
    multiplier = struct.unpack_from("<Q", original, 0x28)[0]
    immediates = [struct.unpack_from("<Q", original, p)[0] for p in [0x40, 0x5F, 0x7E, 0x9D]]
    check(multiplier == 0xF1357AEA2E62A9C5, "64-bit multiplier")
    check([s * multiplier % (1 << 64) for s in seeds] == immediates, "seed products")
    result = dict(
        target_sha256=SHA, start=hex(START), end_exclusive=hex(END), fde=fde.hex(),
        target=dict(bytes=len(original), sha256=sha(original), instructions=original_n, hex=original.hex()),
        source=dict(bytes=len(built), sha256=sha(built), instructions=source_n, hex=built.hex()),
        prefix=dict(length=PREFIX, raw_equal_bytes=sum(x == y for x, y in zip(original[:PREFIX], built)),
                    excluded_four_byte_offsets=fields,
                    residual_offsets=prefix_difference(original, built, fields)),
        seeds=seeds, immediates=list(map(hex, immediates)), calls_in_order=bindings,
        full_match=False, registered_windows=0, rejected_controls=controls)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
