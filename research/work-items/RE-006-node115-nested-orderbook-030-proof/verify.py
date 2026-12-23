"""Static #115 producer -> copy -> first-miss scan -> cursor witness."""
import hashlib
import struct
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# entry, exclusive end, FDE, exclusive end of selected entry path
FRAMES = [
    (0x274f9d0, 0x274fb92, 0x11370c8, 0x274fa8e),
    (0x2cfc8c0, 0x2cfcace, 0x11995d4, 0x2cfc8f5),
    (0x23795c0, 0x2379b6b, 0x10febd0, 0x237969d),
    (0x1d65920, 0x1d659af, 0xce5dec, 0x1d659af),
    (0x447fac0, 0x447fe8e, 0xebc630, 0x447fb0c),
]


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def decode(data, start, end, stop):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    ins = {i.address: i for i in decoder.disasm(data, start)}
    last = ins[max(ins)]
    require(last.address + last.size == end, "short decode")
    require(stop == end or stop in ins, "split instruction")
    lines = []
    for va, i in ins.items():
        if va >= stop:
            break
        if i.group(capstone.CS_GRP_JUMP):
            require(i.operands[0].imm in ins, f"bad branch {va:x}")
        lines.append(f"{va:x} {i.mnemonic} {i.op_str}".rstrip())
    return lines, ins


def check_path(actual, expected):
    require(actual == expected, "entry paths differ from path.txt")


def verify():
    with (ROOT / "artifacts/node/115/hl-node").open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == SHA, "digest")
        print("RE-006 #3915 node115", SHA)
        elf = ELFFile(stream)
        text = elf.get_section_by_name(".text")
        eh = elf.get_section_by_name(".eh_frame")
        ro = elf.get_section_by_name(".rodata")
        require(elf["e_machine"] == "EM_X86_64" and text["sh_flags"] & 4, "ELF")

        def read(section, va, size):
            offset = va - section["sh_addr"]
            require(0 <= offset <= section["sh_size"] - size, "section bounds")
            stream.seek(section["sh_offset"] + offset)
            return stream.read(size)

        expected = (HERE / "path.txt").read_text().splitlines()
        trace, bodies, instructions = [], {}, {}
        for start, end, fde, stop in FRAMES:
            size, delta, rel, length = struct.unpack("<IIii", read(eh, fde, 16))
            cie = fde + 4 - delta
            # zR and zPLR both end their augmentation payload with
            # DW_EH_PE_pcrel | DW_EH_PE_sdata4 for the FDE PC.
            header = read(eh, cie + 4, 21)
            require(header.startswith(bytes.fromhex("00000000017a5200017810011b"))
                    or header == bytes.fromhex("00000000017a504c5200017810079b11244b051b1b"), "CIE")
            require(size >= 12 and fde + 8 + rel == start and start + length == end, "FDE")
            data = read(text, start, length)
            bodies[start] = data
            lines, ins = decode(data, start, end, stop)
            trace.extend(lines)
            instructions.update(ins)
            print(f"FDE {fde:x} [{start:x},{end:x}) {len(ins)} instructions, {len(lines)} checked")
        check_path(trace, expected)
        for site, target in [(0x274fa89, 0x2cfc8c0), (0x2cfc8f0, 0x23795c0),
                             (0x2379648, 0x1d65920)]:
            call = instructions[site]
            require(call.mnemonic == "call" and call.operands[0].imm == target, "call")
            print(f"call {site:x} -> {target:x}")

        def rip(va, index):
            i = instructions[va]
            mem = i.operands[index].mem
            require(mem.base == capstone.x86.X86_REG_RIP, "RIP")
            return va + i.size + mem.disp

        table = rip(0x274fa2a, 1)
        values = struct.unpack("<dd", read(ro, table, 16))
        require(values == (1.0, 1.5), "scale table")
        slot = rip(0x2379697, 0)
        writers = [(info, addend) for section in elf.iter_sections()
                   if section["sh_type"] == "SHT_RELA"
                   for addr, info, addend in struct.iter_unpack("<QQq", section.data())
                   if addr == slot]
        require(writers == [(8, 0x447fac0)], "miss call relocation")
        print(f"scale {table:x} {values}, miss 2379697 via {slot:x} RELATIVE -> 447fac0")

        # Bypass file hash for local counterexamples. Both remain valid CFGs.
        for frame, va, before, after in [(0, 0x274fa51, 0xc8, 0xd0),
                                         (2, 0x2379652, 0x75, 0x74)]:
            start, end, _, stop = FRAMES[frame]
            copy = bytearray(bodies[start])
            require(copy[va - start] == before, "control precondition")
            copy[va - start] = after
            changed, _ = decode(bytes(copy), start, end, stop)
            original = [line for line in expected if start <= int(line.split()[0], 16) < stop]
            diffs = [(a, b) for a, b in zip(original, changed) if a != b]
            require(len(original) == len(changed) and len(diffs) == 1, "control escaped")
            try:
                check_path(changed, original)
            except ValueError:
                print("REJECT", *diffs[0], sep=" | ")
            else:
                raise ValueError("accepted mutated path")


if __name__ == "__main__":
    verify()
