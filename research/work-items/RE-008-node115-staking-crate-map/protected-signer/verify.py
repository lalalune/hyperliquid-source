"""Validate the protected signer-change decision against the original node #115 ELF."""
import argparse
import hashlib
import importlib.util
from pathlib import Path
import struct

import capstone
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
PIN = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FDE = {
    0x3c3d480: 0x3c3f412, 0x3c377b0: 0x3c37ad7, 0x3d3b020: 0x3d3b22e,
    0x3c3f5a0: 0x3c3f77d, 0x37c1f00: 0x37c20ea,
}
# Integer operands are resolved direct branch targets, RIP-relative slots or immediates.
FACTS = {
    0x3c3e062: ("movdqu", "xmm0, xmmword ptr [rbp + 0x3c]"),
    0x3c3e070: ("mov", "eax, dword ptr [rbp + 0x4c]"),
    0x3c3e884: ("call", 0x3c3a700), 0x3c3e88e: ("cmp", 0x1a2),
    0x3c3e893: ("jne", 0x3c3ea53),
    0x3c3e900: ("movdqu", "xmm0, xmmword ptr [rsp + 0x35c]"),
    0x3c3e91b: ("pcmpeqb", "xmm0, xmmword ptr [rsp + 0x1a0]"),
    0x3c3e930: ("cmp", 65535), 0x3c3e935: ("je", 0x3c3e970),
    0x3c3e937: ("mov", "rcx, qword ptr [rsp + 8]"),
    0x3c3e93c: ("mov", "eax, dword ptr [rcx + 0x10]"),
    0x3c3e943: ("movdqu", "xmm0, xmmword ptr [rcx]"),
    0x3c3e959: ("call", 0x64e7f00), 0x3c3e95f: ("mov", 0x155),
    0x3c3e96a: ("je", 0x3c3f087), 0x3c3e9bc: ("call", 0x3cdd700),
    0x3c3f087: ("mov", "word ptr [r12], cx"),
    0x3c3ea31: ("je", 0x3c3e780), 0x3c3ea49: ("call", 0x3c36ba0),
    0x3c377c7: ("cmp", 3), 0x3c377db: ("lea", 0x64fdb90),
    0x3c377f5: ("call", 0x64e5be8), 0x3c37817: ("mov", 0x64dfb50),
    0x3c37859: ("mov", 20), 0x3c37884: ("je", 0x3c378b1),
    0x3c37899: ("jb", 0x3c37a73), 0x3c378bf: ("mov", "rcx, qword ptr [r11 + 0x1e8]"),
    0x3c37a25: ("call", 0x3d3b020), 0x3c37a2f: ("je", 0x3c37a35),
    0x3c37a31: ("xor", "edx, edx"), 0x3c37a48: ("je", 0x3c37a75),
    0x3c37a64: ("call", 0x37c1f00), 0x3c37a6e: ("xor", 1),
    0x3c37a73: ("mov", 1),
    0x3d3b042: ("call", 0x37c5980), 0x3d3b04a: ("je", 0x3d3b1f9),
    0x3d3b0b7: ("call", 0x64e4f48), 0x3d3b0bd: ("cmp", 0x1a2),
    0x3d3b0c4: ("jne", 0x3d3b080), 0x3d3b0c6: ("lea", "rcx, [rsp + 0x72]"),
    0x3d3b0dc: ("mov", "r12, qword ptr [r15 + 0x180]"),
    0x3d3b129: ("mov", 20), 0x3d3b133: ("call", 0x64dfb50),
    0x3d3b159: ("je", 0x3d3b190), 0x3d3b161: ("jmp", 0x3d3b1e0),
    0x3d3b1b8: ("cmp", 65535), 0x3d3b1d1: ("je", 0x3d3b088),
    0x3d3b1d7: ("jmp", 0x3d3b214), 0x3d3b1f9: ("xor", "ecx, ecx"),
    0x3d3b22a: ("mov", 1), 0x3c3f5ba: ("mov", "rbx, qword ptr [rsi + 0xd0]"),
    0x3c3f6a5: ("call", 0x4554cb0), 0x3c3f6ee: ("mov", "eax, dword ptr [rbp + 0x4c]"),
    0x3c3f6f6: ("movups", "xmm0, xmmword ptr [rbp + 0x3c]"), 0x3c3f700: ("mov", 0x1a2),
    0x37c1fb3: ("lea", "rcx, [rax + 0x38]"), 0x37c1fbe: ("lea", "rdx, [rax + 0x18]"),
    0x37c1fd3: ("call", 0x37c3db0), 0x37c1fe1: ("mov", "eax, dword ptr [rdx + 0x18]"),
    0x37c1fed: ("movdqu", "xmm0, xmmword ptr [rdx + 8]"),
    0x37c2049: ("mov", 20), 0x37c2053: ("call", 0x64dfb50),
    0x37c2079: ("je", 0x37c1f40), 0x37c1f66: ("cmp", 65535),
    0x37c1f6b: ("jne", 0x37c20bd), 0x37c20b9: ("xor", "eax, eax"),
    0x37c20d4: ("mov", 1),
}
SLOTS = {0x64e7f00: 0x3c377b0, 0x64e4f48: 0x3c3f5a0, 0x64e5be8: 0x46f3fc0}
# Each XOR changes one decoded decision, width, source field, or direct/indirect target.
MUTATIONS = {
    0x3c3e935: (0, 1), 0x3c3e95f: (2, 1), 0x3c3e959: (2, 8),
    0x3d3b0bd: (-2, 1), 0x3d3b0dc: (-4, 8), 0x3d3b1d1: (0, 1),
    0x37c1fed: (-1, 8), 0x37c2049: (1, 4), 0x37c1f6b: (0, 1),
    0x3c37a6e: (-1, 1),
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def matches(ins, mnemonic, expected):
    if ins is None or ins.mnemonic != mnemonic:
        return False
    if isinstance(expected, str):
        return ins.op_str == expected
    operand = ins.operands[-1]
    if operand.type == X86_OP_MEM and operand.mem.base == X86_REG_RIP:
        return ins.address + ins.size + operand.mem.disp == expected
    return operand.type == X86_OP_IMM and operand.imm == expected


def report():
    helpers = ROOT / "research/work-items/RE-001-node115-registry-row-labels/verify.py"
    spec = importlib.util.spec_from_file_location("staking_elf", helpers)
    elf = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(elf)
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(hashlib.sha256(data).hexdigest() == PIN, "wrong target")
    require(capstone.__version__ == "5.0.7", "Capstone 5.0.7 required")
    image = elf.Image(data)
    _, fdes = elf.eh_frame_records(data, image.sections)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    lines = [f"node115\t{PIN}", "capstone\t5.0.7\tx86-64 Intel"]
    found = {}
    for start, end in sorted(FDE.items()):
        require([f["end"] for f in fdes if f["start"] == start] == [end], f"FDE {start:#x}")
        raw = image.get(start, end - start)
        cursor = start
        for row in decoder.disasm(raw, start):
            require(cursor == row.address, "incomplete instruction decode")
            cursor += row.size
            if row.address in FACTS:
                found[row.address] = row
        require(cursor == end, f"incomplete FDE {start:#x}")
        lines.append(f"fde\t{start:#x}\t{end:#x}\t{hashlib.sha256(raw).hexdigest()}")
    require(found.keys() == FACTS.keys(), "witness outside decoded instructions")
    for address, row in sorted(found.items()):
        require(matches(row, *FACTS[address]), f"{address:#x}: {row.mnemonic} {row.op_str}")
        lines.append(f"insn\t{address:#x}\t{row.bytes.hex()}\t{row.mnemonic} {row.op_str}")
    relocations = image.relocs()
    for slot, target in SLOTS.items():
        require(relocations[slot][:2] == (8, target), f"wrong relative relocation at {slot:#x}")
        lines.append(f"relative\t{slot:#x}\t{target:#x}")
    info, addend, _ = relocations[0x64dfb50]
    require(info & 0xffffffff == 6 and addend == 0, "wrong key-comparison import")
    sections = {s["name"]: s["address"] for s in image.sections}
    name, = struct.unpack("<I", image.get(sections[".dynsym"] + (info >> 32) * 24, 4))
    require(image.get(sections[".dynstr"] + name, 7) == b"memcmp\0", "key comparator")
    lines.append("import\t0x64dfb50\tmemcmp")
    for address, (offset, mask) in MUTATIONS.items():
        raw = bytearray(found[address].bytes)
        raw[offset] ^= mask
        changed = next(decoder.disasm(raw, address), None)
        require(not matches(changed, *FACTS[address]), f"corruption accepted at {address:#x}")
        lines.append(f"rejected\t{address:#x}\t{raw.hex()}")
    print(f"{len(FDE)} FDEs, {len(FACTS)} instructions, {len(SLOTS)} relative slots, memcmp import, {len(MUTATIONS)} rejected controls")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    output = report()
    path = HERE / "native.tsv"
    if args.write:
        path.write_text(output)
    else:
        require(path.read_text() == output, "retained report differs")
