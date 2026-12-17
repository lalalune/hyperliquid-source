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
bounds = [(0x44d7b10,0x44d7f07),(0x3689fd0,0x368a570),(0x36898b0,0x3689fc5),(0x3935fe0,0x39362ba)]
records("-wf", *(f"pc={a:016x}..{b:016x}" for a,b in bounds))
cs = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
cs.detail = True
code = {}
for a,b in bounds:
    for i in cs.disasm(image[a-4096:b-4096],a):
        code[i.address] = i
    assert i.address+i.size == b


def verify(decode):
    used = []
    def sequence(at, expected):
        for line in expected:
            i = decode[at]
            assert (i.mnemonic+" "+i.op_str).rstrip() == line, hex(at)
            used.append(at)
            at += i.size
    for start,save,out,base,reg,caller,offset,end,entry in [
        (0x368a1fd,0x368a21c,0x368a4d6,240,"rbx",0x44d7e54,16,0x44d7e6b,0x3689fd0),
        (0x3689b56,0x3689b79,0x3689f0b,296,"r12",0x44d7ea4,208,0x44d7ec1,0x36898b0)
    ]:
        sequence(start,[f"mov qword ptr [rsp + {base+k:#x}], 0" for k in (8,24)]
                 + ["mov ecx, 1","xor ebp, ebp"])
        sequence(save,[f"mov qword ptr [rsp + {base:#x}], rcx"])
        sequence(out,[f"movups xmm0, xmmword ptr [rsp + {base:#x}]",
                      f"movups xmm1, xmmword ptr [rsp + {base+16:#x}]",
                      f"movups xmmword ptr [{reg} + 0x10], xmm1",
                      f"movups xmmword ptr [{reg}], xmm0"])
        sequence(caller,[f"call {entry:#x}",f"cmp qword ptr [rsp + {offset:#x}], 0",
                         f"je {end:#x}",f"lea rdi, [rsp + {offset+8:#x}]","call 0x3935fe0"])
        # Check explicit stores including SIMD overlaps after the saved tag.
        for va,i in decode.items():
            if save < va < out:
                for op in i.operands:
                    if op.type == capstone.CS_OP_MEM and op.access & capstone.CS_AC_WRITE and i.reg_name(op.mem.base) == 'rsp':
                        assert op.mem.disp+op.size <= base or op.mem.disp >= base+32
    sequence(0x44d7e42,["lea rdi, [rsp + 0x10]"])
    sequence(0x44d7e8f,["lea rdi, [rsp + 0xd0]"])
    sequence(0x3689ff7,["mov qword ptr [rbx], 0"])
    sequence(0x36898e7,["mov qword ptr [r12], 0"])
    sequence(0x3935fe0,["push "+r for r in "rbp r15 r14 r13 r12 rbx rax".split()]
             + ["mov rbx, qword ptr [rdi]","test rbx, rbx","je 0x39361ab"])
    sequence(0x39361ab,["add rsp, 8"]+["pop "+r for r in "rbx r12 r13 r14 r15 rbp".split()]+["ret"])
    return used


sites = verify(code)
for va in sites:
    i = code[va]
    print(hex(va),i.bytes.hex(),i.mnemonic,i.op_str)
    changed = bytearray(i.bytes)
    changed[-1] ^= 1
    mutant = next(cs.disasm(bytes(changed),va),None)
    if mutant is not None:
        try:
            verify({**code,va:mutant})
        except AssertionError:
            continue
        raise ValueError(hex(va))
print("rejected bit flips",len(sites))
