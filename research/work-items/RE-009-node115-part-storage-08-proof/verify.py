"""RE-009 archive identifier dispatch. Run from the repository root."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess

import capstone
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def read(elf, va, size):
    elf.stream.seek(next(elf.address_offsets(va, size)))
    data = elf.stream.read(size)
    assert len(data) == size
    return data


def decode(data, va):
    ins = {i.address: i for i in md.disasm(data, va)}
    assert sum(i.size for i in ins.values()) == len(data)
    for i in ins.values():
        if i.group(capstone.CS_GRP_JUMP) and i.operands[0].type == capstone.CS_OP_IMM:
            assert i.operands[0].imm in ins
    return ins


def check(ins, addr, expected):
    i = ins[addr]
    actual = f"{i.mnemonic} {i.op_str}".strip()
    assert actual == expected, (hex(addr), actual, expected)
    print(f"{addr:x} {i.bytes.hex()} {actual}")


def dispatch(table):
    for marker, dest in zip((196, 197, 198, 217, 218, 219),
                            (0x1342, 0x128e, 0x126f, 0x13c6, 0x1392, 0x13e1)):
        delta = struct.unpack_from("<i", table, 4 * (marker - 192))[0]
        assert 0x4b7e18 + delta == 0x18c0000 + dest


def visitor(data, va):
    ins = list(decode(data, va).values())
    cmps = [i for i in ins if i.mnemonic == "cmp"]
    assert len(cmps) == 8 and cmps[0].op_str == "rdx, 7"
    for offset, (cmp, byte) in enumerate(zip(cmps[1:], b"Reth115")):
        mem = cmp.operands[0].mem
        assert cmp.operands[0].size == 1 and cmp.reg_name(mem.base) == "rsi"
        assert mem.disp == offset and not mem.index and cmp.operands[1].imm == byte
    failure = next(i.address + i.size for i in ins if i.mnemonic == "ret")
    for cmp in cmps:
        jump = ins[ins.index(cmp) + 1]
        assert jump.mnemonic == "jne" and jump.operands[0].imm == failure
    assert ins[ins.index(cmps[-1]) + 2].op_str == "byte ptr [rax], 9"


def corrupt(fn, data, offset):
    changed = bytearray(data)
    changed[offset] ^= 1
    try:
        fn(bytes(changed))
    except AssertionError:
        return
    raise ValueError(f"mutation accepted at {offset}")


def target(elf):
    dwarf = elf.get_dwarf_info()
    eh = dwarf.eh_frame_sec
    cfi = CallFrameInfo(eh.stream, eh.size, eh.address, dwarf.structs, for_eh_frame=True)
    ins = {}
    for va, end, fde in [(0x17b82e0, 0x17b85b5, 0x1084de4),
                         (0x18c10c0, 0x18c1788, 0x10944a0),
                         (0x22dc350, 0x22dc41b, 0x10ef184),
                         (0x16815e0, 0x16817d7, 0xcc3190),
                         (0x141ca00, 0x141cc35, 0x103ddc4)]:
        entry = cfi._parse_entry_at(fde - eh.address)
        assert entry["initial_location"] == va and entry["address_range"] == end - va
        body = read(elf, va, end - va)
        code = decode(body, va)
        print(f"FDE {va:x}..{end:x} instructions={len(code)}", hashlib.sha256(body).hexdigest())
        ins.update(code)
    table = read(elf, 0x4b7e18 + 192 * 4, 128)
    dispatch(table)
    print("c0..df", table.hex())
    for marker in (196, 197, 198, 217, 218, 219):
        corrupt(dispatch, table, (marker - 192) * 4)
    for addr, op in [
        (0x17b83d3, "mov edx, 1"), (0x17b83d8, "call 0x18c10c0"),
        (0x18c1131, "and r8b, 0x1f"), (0x18c1137, "jb 0x18c1312"),
        (0x18c114f, "jmp r10"), (0x18c1287, "bswap ecx"),
        (0x18c149e, "rol cx, 8"), (0x18c1360, "jmp 0x18c14b1"),
        (0x18c14b6, "jb 0x18c1516"), (0x18c14c4, "test dl, dl"),
        (0x18c14c6, "je 0x18c166a"), (0x18c14d5, "call 0x22dc350"),
        (0x18c14da, "jmp 0x18c1168"), (0x18c14e6, "rol dx, 8"),
        (0x18c1505, "bswap eax"), (0x18c1514, "jae 0x18c152c"),
        (0x1681612, "movabs r11, 0x8080808080808080"),
        (0x16817be, "mov qword ptr [rax + 8], rcx"),
        (0x16817c9, "mov ecx, 1"), (0x16817ce, "mov qword ptr [rax], rcx"),
        (0x18c154e, "cmp dword ptr [rsp], 1"), (0x18c1552, "jne 0x18c1574"),
        (0x18c155f, "call 0x22dc350"), (0x18c1564, "cmp byte ptr [rsp + 0x20], 9"),
        (0x18c1569, "jne 0x18c15c6"), (0x18c1581, "call 0x22dc420"),
        (0x18c15d3, "mov byte ptr [r15], 7"), (0x18c15ef, "call 0x189f500"),
        (0x22dc3ca, "call 0x17fbba0"), (0x141cacf, "mov byte ptr [rbx + r14 + 2], 0xbd"),
        (0x141cad5, "mov word ptr [rbx + r14], 0xbfef"),
        (0x22dc3f0, "xor edx, edx"), (0x22dc40b, "xor edx, edx"),
    ]:
        check(ins, addr, op)
    slots = {0x64df640: 0x141ca00, 0x64dfca8: 0x16815e0, 0x642d0b8: 0x5eab42,
             0x64df4a0: 0x635de30}
    for addr, slot in [(0x18c1141, 0x4b7e18), (0x22dc3a0, 0x64df640),
                       (0x18c1548, 0x64dfca8), (0x22dc3b5, 0x642d0b8),
                       (0x22dc3f2, 0x64df4a0), (0x22dc40d, 0x64df4a0)]:
        i = ins[addr]
        assert i.reg_name(i.operands[-1].mem.base) == "rip"
        assert addr + i.size + i.disp == slot
        print(f"{addr:x} {i.mnemonic} -> {slot:x}")
    rela = elf.get_section_by_name(".rela.dyn").data()
    assert {a: d for a, t, d in struct.iter_unpack("<QQq", rela)
            if a in slots and t == 8} == slots
    assert read(elf, 0x5eab42, 7) == b"Reth115" and read(elf, 0x642d0c0, 8) == struct.pack("<Q", 7)
    body = read(elf, 0x22dc350, 203)
    visitor(body, 0x22dc350)
    for offset in (15, 20, 61):
        corrupt(lambda b: visitor(b, 0x22dc350), body, offset)
    print("rejected six dispatch corruptions and three visitor corruptions")
    for i in md.disasm(body[:72], 0x22dc350):
        print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    print("target", body.hex())
    return body


def tests(original):
    command = ("cargo +1.95.0 test --manifest-path src/node115-db/archive-block/Cargo.toml "
               "--release --offline --locked -j2 --target-dir work/arc08 --test envelope "
               "--test variant_bytes --message-format=json -- --nocapture --test-threads=1")
    print(command)
    log = subprocess.check_output(command.split(), text=True)
    binaries = {}
    for line in log.splitlines():
        if not line.startswith("{"):
            print(line)
            continue
        msg = json.loads(line)
        if msg.get("executable"):
            binaries[msg["target"]["name"]] = msg["executable"]
    for name in ("envelope", "variant_bytes"):
        binary = binaries[name]
        symbols = subprocess.check_output(["nm", "-CS", binary], text=True)
        row, = [s for s in symbols.splitlines() if "EvmBlockWire" in s and s.endswith("::visit_bytes")]
        va, length = (int(n, 16) for n in row.split()[:2])
        with open(binary, "rb") as stream:
            rebuilt = read(ELFFile(stream), va, length)
        visitor(rebuilt, va)
        prefix = next((n for n, (x, y) in enumerate(zip(original, rebuilt)) if x != y),
                      min(len(original), length))
        print(name, "length", length, "raw common prefix", prefix, "equal", original == rebuilt)
        print(rebuilt.hex())


with NODE.open("rb") as stream:
    assert hashlib.file_digest(stream, "sha256").hexdigest() == SHA
    print("RE-009 #115", SHA, "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    stream.seek(0)
    tests(target(ELFFile(stream)))
