"""Static Linux x86-64 #115 entry check. Run from repository root."""
from pathlib import Path
import hashlib
import subprocess
import sys
import capstone

if not __debug__:
    raise SystemExit("assertions required")
node = "artifacts/node/115/hl-node"
image = Path(node).read_bytes()
digest = hashlib.sha256(image).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-005 #115", digest, sys.version.split()[0], capstone.__version__)
print(subprocess.check_output(["readelf", "--version"], text=True).splitlines()[0])


def records(option, *patterns):
    lines = subprocess.check_output(["readelf", option, node], text=True).splitlines()
    for pattern in patterns:
        hit, = [line for line in lines if pattern in line]
        print(hit)


records("-WS", ".text             PROGBITS        0000000001419300 1418300")
records("-Wr", "00000000064dfb50  0000000c00000006 R_X86_64_GLOB_DAT")
bounds = [(0x44d7b10, 0x44d7f07), (0x3689fd0, 0x368a570), (0x36898b0, 0x3689fc5),
          (0x45541a0, 0x45544cc), (0x455b110, 0x455b30d)]
records("-wf", *(f"pc={a:016x}..{b:016x}" for a,b in bounds))
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoder.detail = True
code = {}
for a,b in [(0x44d7e54,0x44d7e6b),(0x44d7ea4,0x44d7ec1),*bounds[1:]]:
    for i in decoder.disasm(image[a-4096:b-4096],a):
        print(hex(i.address),i.bytes.hex(),(i.mnemonic+" "+i.op_str).rstrip())
        code[i.address] = i
    assert i.address+i.size == b


def check(c):
    for va, expected in {
        0x44d7e54:"call 0x3689fd0", 0x44d7ea4:"call 0x36898b0",
        0x368a051:"test byte ptr [rsp + 0xa0], 1", 0x3689935:"test byte ptr [rsp + 0x90], 1",
        0x368a062:"lea rcx, [rsp + 0xa8]", 0x3689946:"lea r14, [rsp + 0x91]",
        0x368a0f5:"lea rdi, [rsp + 0xc8]", 0x3689a1e:"lea rdi, [rsp + 0x70]",
        0x368a100:"call 0x45541a0", 0x368a327:"call 0x45541a0",
        0x3689a26:"call 0x455b110", 0x3689d22:"call 0x455b110",
        0x368a117:"jae 0x368a21c", 0x3689a3d:"jae 0x3689b75",
        0x368a139:"lea rcx, [rdx + rdx*2]", 0x3689a5c:"lea rcx, [rdx + rdx*2]",
        0x368a13d:"shl rcx, 5", 0x3689a60:"shl rcx, 5",
        0x368a144:"add rax, 0x20", 0x3689a68:"add r15, 0x20",
        0x368a0b8:"mov rsi, qword ptr [rax + 0x38]", 0x3689a7c:"mov rcx, qword ptr [r15 + 0x38]",
        0x368a0bf:"je 0x368a179", 0x3689a83:"je 0x3689ae1",
        0x368a1f7:"jne 0x368a500", 0x3689b50:"jne 0x3689f45",
        0x368a500:"ud2", 0x3689f45:"ud2",
        0x368a215:"mov ecx, 1", 0x3689b6e:"mov ecx, 1",
        0x368a21c:"mov qword ptr [rsp + 0xf0], rcx", 0x3689b79:"mov qword ptr [rsp + 0x128], rcx",
        0x368a4d6:"movups xmm0, xmmword ptr [rsp + 0xf0]", 0x3689f0b:"movups xmm0, xmmword ptr [rsp + 0x128]",
    }.items():
        i = c[va]
        assert (i.mnemonic+" "+i.op_str).rstrip() == expected, hex(va)
    for (a,b), width in zip(bounds[3:],(20,32)):
        sites = []
        for va,i in c.items():
            if not a <= va < b:
                continue
            if i.mnemonic == "mov" and i.op_str.startswith("edx, "):
                length = i.op_str
            if i.mnemonic == "call":
                assert length == f"edx, {width:#x}"
                assert i.op_str.startswith("qword ptr [rip +") and va+i.size+i.disp == 0x64dfb50
                sites.append(va)
                length = None
        assert len(sites) == 5
    return True


assert check(code)
for va in (0x368a051,0x3689935,0x368a062,0x3689946,0x368a100,0x3689a26,
           0x368a13d,0x3689a60,0x368a0b8,0x3689a7c,0x368a1f7,0x3689b50,
           0x45541e4,0x455b149,0x45541ee,0x455b152):
    buf = bytearray(code[va].bytes)
    buf[-1] ^= 1
    changed, = decoder.disasm(buf,va)
    try:
        check({**code, va:changed})
    except AssertionError:
        print("rejected",hex(va),changed.mnemonic,changed.op_str)
    else:
        raise AssertionError(hex(va))
print("verified 10 memcmp references, 4 nested search calls, 16 rejected mutations")
