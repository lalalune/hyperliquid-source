"""Static ELF and independent TWAP Rust comparison. Run from checkout root."""
import hashlib
import struct
import subprocess
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("requires assertions")

IMAGE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SRC = Path("src/node115-twap-action-wire")
WRITER = 0x41c6610
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def decode(start, data):
    if not data:
        raise ValueError("decode requires non-empty data")
    ins = {i.address: i for i in MD.disasm(data, start)}
    assert sum(i.size for i in ins.values()) == len(data)
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            assert i.operands[0].imm in ins, hex(i.address)
    return ins


def load(elf):
    text = elf.get_section_by_name(".text")
    frame = elf.get_section_by_name(".eh_frame")
    frames = frame.data()
    ins = {}
    # These two CIEs specify pcrel signed four-byte initial locations.
    for start, fde, size in [
        (0x3c213c0, 0x12438b4, 1486), (0x3c4baf0, 0xe5461c, 612),
        (0x3c4bfa0, 0xe546ac, 508), (WRITER, 0xe7d35c, 532),
        (0x3d52310, 0xe5e7b4, 78),
    ]:
        offset = fde - frame["sh_addr"]
        _, back, delta, span = struct.unpack_from("<IIiI", frames, offset)
        cie = fde + 4 - back
        assert cie in (0xca6ed8, 0x103d604)
        assert frames[cie - frame["sh_addr"] + (16 if cie == 0xca6ed8 else 23)] == 0x1b
        assert (fde + 8 + delta, span) == (start, size)
        pos = text["sh_offset"] + start - text["sh_addr"]
        elf.stream.seek(pos)
        body = elf.stream.read(size)
        ins.update(decode(start, body))
        print(f"FDE {fde:x} [{start:x},{start+size:x}) {size} bytes")
        if start == WRITER:
            writer = body
    call = ins[0x41c66ff]
    slot = call.address + call.size + call.disp
    rela = elf.get_section_by_name(".rela.dyn")
    symbols = elf.get_section(rela["sh_link"])
    for r in rela.iter_relocations():
        if r["r_offset"] == slot:
            assert r["r_info_type"] == 6
            assert symbols.get_symbol(r["r_info_sym"]).name == "memcpy"
            print(f"GLOB_DAT {slot:x} memcpy")
            break
    else:
        raise AssertionError("missing copy relocation")
    return ins, writer


def anchors(ins, log=True):
    for line in """
3c2177d mov rsi, r14
3c21783 call 0x3c4baf0
3c4bb72 jno 0x3c4bb8e
3c4bb99 call 0x3c4bfa0
3c4bbe8 jne 0x3c4bc08
3c4bc08 mov rsi, qword ptr [r15 + 0x28]
3c4bc0c mov rdx, qword ptr [r15 + 0x30]
3c4bc13 call 0x41c6610
3c4c019 mov rsi, qword ptr [r15 + 8]
3c4c01d mov rdx, qword ptr [r15 + 0x10]
3c4c024 call 0x41c6610
41c661b mov rbx, rdx
41c661e mov r15, rsi
41c6624 mov r13d, ebx
41c6627 cmp ebx, 0x20
41c662a jae 0x41c6688
41c662c mov bpl, 0xa0
41c6640 movzx esi, bl
41c6645 call 0x3d52310
3d52315 lea edx, [rcx - 0xc0]
3d5231b cmp edx, 0x20
3d5231e jae 0x3d52321
3d52331 cmp ecx, 0xa0
3d52339 and sil, 0x1f
3d5233d or sil, 0xa0
41c664e mov byte ptr [rdi + r12], al
41c6659 cmp bpl, 0xdb
41c665d je 0x41c66c7
41c665f cmp ebp, 0xda
41c6665 jne 0x41c66e6
41c6669 rol bp, 8
41c667d mov word ptr [rdi + r12], bp
41c6688 cmp r13d, 0x100
41c668f jae 0x41c6722
41c66a9 mov byte ptr [rdi + r12], 0xd9
41c66be mov byte ptr [rdi + r12], bl
41c66c7 bswap r13d
41c66da mov dword ptr [rdi + r12], r13d
41c6722 cmp r13d, 0x10000
41c6729 setb bpl
41c672d xor bpl, 0xdb
41c6738 jne 0x41c663c
41c66ec cmp rbx, rax
41c66ef ja 0x41c6762
41c66f1 test rbx, rbx
41c66f4 je 0x41c6705
41c6773 mov rdx, rbx
41c6776 call 0x43bd910
41c6783 jmp 0x41c66f6
41c66f9 mov rsi, r15
41c66fc mov rdx, rbx
41c66ff call qword ptr [rip + 0x2318e03]
41c6705 add r12, rbx
41c6708 mov qword ptr [r14 + 0x10], r12
""".strip().splitlines():
        va, expected = line.split(" ", 1)
        i = ins[int(va, 16)]
        actual = i.mnemonic + " " + i.op_str
        assert actual == expected, (va, actual)
        if log:
            print(va, i.bytes.hex(), actual)


def compare(ins):
    def imm(va):
        return ins[va].operands[-1].imm

    small, medium, large = map(imm, (0x41c6627, 0x41c6688, 0x41c6722))
    lows = [0, 1, 30, 31, 32, 33, 254, 255, 256, 257, 0x1234,
            65534, 65535, 65536, 65537, 0x12345678, 0xffffffff]
    lengths = [hi << 32 | lo for hi in (0, 1, 0x7fffffff) for lo in lows]
    cmd = ["cargo", "+1.95.0", "run", "--offline", "--locked", "-j2", "-q",
           "--manifest-path", str(SRC / "Cargo.toml"), "--target-dir", "work/aw09/build",
           "--example", "twap_string", "--", *map(str, lengths)]
    print(" ".join(cmd))
    rows = subprocess.check_output(cmd, text=True).splitlines()
    for n, row in zip(lengths, rows, strict=True):
        low = n & 0xffffffff
        if low < small:
            header = bytes([imm(0x3d5233d) | (low & imm(0x3d52339))])
        elif low < medium:
            header = bytes([imm(0x41c66a9), low])
        else:
            short = low < large
            header = bytes([imm(0x41c672d) ^ short]) + low.to_bytes(2 if short else 4, "big")
        policy = "ok" if n == low else "reject"
        assert row == f"{n} {header.hex()} {policy}", row
        print(row)
    print(len(rows), "plans passed;", 2 * sum(n <= 65537 for n in lengths), "order tails passed")


print("RE-005 #3912 node #115", SHA, "capstone", cs.__version__, "pyelftools", elftools.__version__)
assert hashlib.sha256(IMAGE.read_bytes()).hexdigest() == SHA
with IMAGE.open("rb") as f:
    ins, writer = load(ELFFile(f))
anchors(ins)
for va in (0x41c6627, 0x41c66fc):
    bad = bytearray(writer)
    bad[va - WRITER + ins[va].size - 1] ^= 1
    changed = decode(WRITER, bad)
    try:
        anchors(ins | changed, False)
    except AssertionError as err:
        assert err.args[0][0] == f"{va:x}"
        print("rejected mutated writer", err)
    else:
        raise AssertionError("accepted corrupt writer")
compare(ins)
