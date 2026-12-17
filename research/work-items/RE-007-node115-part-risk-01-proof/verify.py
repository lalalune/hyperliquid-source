"""RE-007 static #115 clawback branch and Rust regression check. Run from repo root."""
import hashlib
import struct
import subprocess
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("run without -O")
path = Path("artifacts/node/115/hl-node")
with path.open("rb") as stream:
    digest = hashlib.file_digest(stream, "sha256").hexdigest()
    assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    print("RE-007 #115", digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
    elf = ELFFile(stream)
    assert elf["e_machine"] == "EM_X86_64"

    def read(va, n):
        stream.seek(next(elf.address_offsets(va, n)))
        data = stream.read(n)
        assert len(data) == n
        return data

    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    code = {}
    for fde, start, end in [(0x12427cc, 0x3bfb650, 0x3bfbeee),
                            (0x12428c8, 0x3bfd3c0, 0x3bfdb3c),
                            (0x125d6bc, 0x3d5e540, 0x3d5e817)]:
        back, delta, length = struct.unpack("<IiI", read(fde + 4, 12))
        cie = fde + 4 - back
        assert cie == 0x103d604 and read(cie + 8, 6) == b"\x01zPLR\x00"
        assert read(cie + 24, 1) == b"\x1b"  # pcrel sdata4
        assert fde + 8 + delta == start and start + length == end
        body = read(start, length)
        ins = list(decoder.disasm(body, start))
        assert ins[-1].address + ins[-1].size == end
        code.update((i.address, i) for i in ins)
        print(f"FDE {fde:#x} [{start:#x},{end:#x})", hashlib.sha256(body).hexdigest())

    def ref(addr):
        i = code[addr]
        assert i.operands[1].mem.base == cs.x86.X86_REG_RIP
        return addr + i.size + i.disp

    assert ref(0x3bfbc83) == 0x458e48 and ref(0x3bfd553) == 0x4590b8
    assert read(ref(0x3bfbc83), 8) == struct.pack("<d", 0.01)
    assert read(ref(0x3bfd553), 8) == struct.pack("<d", 1.01)
    fmt = b"\x1fcould not distribute remainder=\xc0\x11 to match exactly\x00"
    assert ref(0x3bfd886) == 0x4424b7 and read(ref(0x3bfd886), len(fmt)) == fmt
    print("fraction 0.01 upper 1.01 format", fmt)

for addr, expected in {
    0x3bfbc96: "call 0x3bfd3c0", 0x3bfd4d6: "call 0x3d5e540",
    0x3bfd51f: "sub rax, r13", 0x3bfd52a: "jae 0x3bfd848",
    0x3bfd530: "sub r13, rcx", 0x3bfd533: "mov qword ptr [rsp + 0x138], r13",
    0x3bfd545: "ucomisd xmm1, xmm0", 0x3bfd55b: "ucomisd xmm0, xmm1",
    0x3bfd85b: "mov rax, r13", 0x3bfd85e: "test rax, rax",
    0x3bfd861: "je 0x3bfd8e8", 0x3bfd867: "lea rax, [rsp + 0x138]",
    0x3bfd8c4: "mov word ptr [r14], 0x109",
}.items():
    i = code[addr]
    assert f"{i.mnemonic} {i.op_str}" == expected, (hex(addr), i.op_str)

def check_skip(addr, data):
    i = next(decoder.disasm(data, addr))
    if i.mnemonic != "jb" or i.operands[0].imm != 0x3bfd85b:
        raise ValueError(f"{addr:#x} {i.mnemonic} {i.op_str}")

for addr in (0x3bfd54d, 0x3bfd55f):
    data = bytearray(code[addr].bytes)
    check_skip(addr, data)
    data[1] ^= 1  # change JB to JAE, same relative displacement
    try:
        check_skip(addr, data)
    except ValueError as error:
        print("rejected mutated branch", error)
    else:
        raise AssertionError("corrupt branch accepted")

for addr, i in code.items():
    if (0x3bfd512 <= addr <= 0x3bfd55f or 0x3bfd85b <= addr <= 0x3bfd886 or
            addr in (0x3bfbc83, 0x3bfbc96, 0x3bfd3d1, 0x3bfd4d6, 0x3d5e63b,
                     0x3d5e66e, 0x3d5e673, 0x3d5e695, 0x3d5e6e1, 0x3bfd675,
                     0x3bfd678, 0x3bfd693, 0x3bfd8a1, 0x3bfd8c4)):
        print(f"{addr:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")

for target, excess in ((2**54-1, 1), (2**60-37, 37)):
    assert int(float(target)) - target == excess
    print("single holder target", target, "excess", excess)
cmd = "cargo +1.95.0 test -j 2 --offline --locked --target-dir work/risk01-target --manifest-path src/clearinghouse/Cargo.toml --test spot_clawback_115"
print(cmd, flush=True)
subprocess.run(cmd.split(), check=True)
