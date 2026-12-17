"""Static #115 paired event-context branches. Run from the checkout root."""
import hashlib
import struct
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

PIN = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET = 0x421dc00
# FDE, start, end, selector, state reg, extra reg, mode offset, scratch, copy
ROWS = [
    (0x1108214, 0x23e88a0, 0x23ea307, 0x23e8f70, "r13", "r14", 0xb9a, 0x2c0, 0xf0),
    (0x1108268, 0x23ea310, 0x23ebe9f, 0x23ea9e9, "r15", "rax", 0xb9a, 0x2b0, 0xf0),
    (0x138a644, 0x58fabd0, 0x58fc76e, 0x58fb3a8, "rbp", "rax", 0x170a, 0x2c0, 0x100),
    (0x138a698, 0x58fc770, 0x58fe4cb, 0x58fcfe0, "r15", "r13", 0xb9a, 0x2d0, 0x110),
    (0x138a6ec, 0x58fe4d0, 0x590006e, 0x58feca8, "rbp", "rax", 0xb9a, 0x2c0, 0x100),
    (0x138a740, 0x5900070, 0x5901dcb, 0x59008e0, "r15", "r13", 0x170a, 0x2d0, 0x110),
]


def check_fde(section, address, start, end):
    # This shared CIE uses a PC-relative signed 32-bit initial location.
    offset = address - section["sh_addr"]
    size, back, delta, length = struct.unpack_from("<IIiI", section.data(), offset)
    assert size == 0x50 and address + 4 - back == 0x103d604
    assert address + 8 + delta == start and length == end - start
    print(f"FDE {address:#x} [{start:#x},{end:#x})")


def verify(body, row, verbose):
    _, start, end, pc, state, extra, mode, buf, dest = row
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ins = {i.address: i for i in md.disasm(body, start)}
    last = ins[max(ins)]
    assert last.address + last.size == end
    calls = [a for a, i in ins.items() if (i.mnemonic, i.op_str) == ("call", hex(TARGET))]
    assert len(calls) == 2

    def take(expected):
        nonlocal pc
        i = ins[pc]
        actual = f"{i.mnemonic} {i.op_str}"
        assert actual == expected, (hex(pc), actual, expected)
        if verbose:
            print(f"{pc:x} {i.bytes.hex():16} {actual}")
        pc += i.size

    def edge(op):
        addr = int(ins[pc].op_str, 16)
        assert addr in ins
        take(f"{op} {addr:#x}")
        return addr

    base, index, mask, spills = {
        0xf0: ("rdx", "rbx", "rbx", []) if extra == "r14" else
              ("rdx", "r14", "r14", [(0x90, "rsi")]),
        0x100: ("rbx", "r13", "r12", []),
        0x110: ("rdx", "r12", "rbp", [(0x40, "rsi"), (0x80, "rdi")]),
    }[dest]
    take(f"lea rax, [{base} + {index}]")
    take("inc rax")
    if mask != index:
        take(f"mov {mask}, {index}")
    take(f"sar {mask}, 0x3f")
    take(f"and {mask}, rax")
    for offset, reg in spills:
        take(f"mov qword ptr [rsp + {offset:#x}], {reg}")
    loaded = edge("je")
    take(f"cmp {mask}, 1")
    bypass = edge("jne")
    forced = pc
    pc = bypass
    flag, present, clear_flag, clear_present = {
        "r14": ("al", "r15b", "eax", "r15d"),
        "rax": ("bpl", "r12b", "ebp", "r12d") if dest == 0xf0 else
               ("al", "bl", "eax", "ebx"),
        "r13": ("r12b", "r14b", "r12d", "r14d"),
    }[extra]
    take(f"mov {flag}, 1")
    take(f"xor {clear_present}, {clear_present}")
    join = edge("jmp")
    for branch, call in zip((forced, loaded), calls):
        pc = branch
        take(f"cmp dword ptr [{state}], 1")
        zero = edge("jne")
        if branch == loaded:
            if extra == "rax":
                slot = 0x48 if dest == 0xf0 else 0x18
                take(f"mov rax, qword ptr [rsp + {slot:#x}]")
            take(f"mov r8, qword ptr [{extra} + 0x58]")
        take(f"mov rcx, qword ptr [{state} + 8]")
        take(f"mov rdx, qword ptr [{state} + 0x28]")
        take(f"movzx esi, byte ptr [{state} + {mode:#x}]")
        take(f"lea rdi, [rsp + {buf:#x}]")
        if branch == forced:
            take("xor r8d, r8d")
        assert pc == call
        take(f"call {TARGET:#x}")
        copy = edge("jmp")
        pc = zero
        take("xorps xmm0, xmm0")
        for offset in (buf + 16, buf):
            take(f"movaps xmmword ptr [rsp + {offset:#x}], xmm0")
        assert pc == copy
        take(f"movaps xmm0, xmmword ptr [rsp + {buf:#x}]")
        take(f"movaps xmm1, xmmword ptr [rsp + {buf+16:#x}]")
        take(f"movaps xmmword ptr [rsp + {dest+16:#x}], xmm1")
        take(f"movaps xmmword ptr [rsp + {dest:#x}], xmm0")
        if branch == forced:
            take(f"mov {flag}, 1")
            take(f"mov {present}, 1")
            assert edge("jmp") == join
        else:
            take(f"mov {present}, 1")
            take(f"xor {clear_flag}, {clear_flag}")
            assert pc == join
    print(f"calls {calls[0]:#x} {calls[1]:#x} mode={mode:#x} {extra}+0x58 join={join:#x}")


def main():
    if not __debug__:
        raise SystemExit("assertions required")
    path = Path("artifacts/node/115/hl-node")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    assert digest == PIN
    print("RE-010 #3914 node #115", digest, "capstone", capstone.__version__)
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        eh = elf.get_section_by_name(".eh_frame")
        text = elf.get_section_by_name(".text")
        data, origin = text.data(), text["sh_addr"]
        check_fde(eh, 0x1297afc, TARGET, 0x421e171)
        for row in ROWS:
            check_fde(eh, *row[:3])
            body = data[row[1]-origin:row[2]-origin]
            verify(body, row, row == ROWS[0])
        row = ROWS[0]
        bad = bytearray(data[row[1]-origin:row[2]-origin])
        pos = 0x23e90b9 - row[1]
        assert bad[pos] == 0x58
        bad[pos] = 0x50
        try:
            verify(bytes(bad), row, False)
        except AssertionError as err:
            assert err.args[0][0] == "0x23e90b6"
            print("rejected changed field displacement", err)
        else:
            raise AssertionError("accepted corrupt caller")


if __name__ == "__main__":
    main()
