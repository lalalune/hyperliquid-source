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
records("-Wr","00000000064df4a0  0000000000000008 R_X86_64_RELATIVE                         635de30")
bounds = [(0x458cd30,0x458ce56),(0x4590880,0x45909a6),
          (0x4533e50,0x4533ec4),(0x4533ad0,0x4533b44),
          (0x452ef20,0x452f08a),(0x452dd80,0x452deca),
          (0x3689fd0,0x368a570),(0x36898b0,0x3689fc5)]
records("-wf", *(f"pc={a:016x}..{b:016x}" for a,b in bounds))
cs = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
cs.detail = True
code = {}
for a,b in bounds:
    for i in cs.disasm(image[a-4096:b-4096],a):
        code[i.address] = i
        if a < 0x4000000 and not (0x368a26b <= i.address < 0x368a4d6 or
                                   0x3689bd6 <= i.address < 0x3689f0b):
            continue
        print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
    assert i.address+i.size == b


def compare(left,right):
    a,b = left
    x,y = right
    assert b-a == y-x
    diffs = 0
    for va,i in code.items():
        if not a <= va < b:
            continue
        j = code[x+va-a]
        assert i.size == j.size
        if i.mnemonic != "call":
            assert i.bytes == j.bytes
            continue
        assert j.mnemonic == "call"
        if i.operands[0].type == capstone.CS_OP_IMM:
            assert i.bytes[:1] == j.bytes[:1] == b'\xe8'
            u,v = i.operands[0].imm,j.operands[0].imm
            assert (u,v) in [(0x452ef20,0x452dd80),(0x4533e50,0x4533ad0),(0x63f0a50,0x63f0a50)]
        else:
            assert i.bytes[:2] == j.bytes[:2] == b'\xff\x15'
            u,v = [k.address+k.size+k.disp for k in (i,j)]
            assert u == v == 0x64df4c0
        print("call",hex(va),hex(j.address),hex(u),hex(v))
        diffs += 4
    print("pair",hex(a),hex(x),"bytes",b-a,"masked call bytes",diffs)


compare(*bounds[:2])
compare(*bounds[2:4])


def check(c):
    expected = {
        0x368a327:"call 0x45541a0",0x3689d22:"call 0x455b110",
        0x368a32e:"jne 0x368a272",0x3689d29:"jne 0x3689bf3",
        0x368a439:"call 0x3935fe0",0x3689e72:"call 0x3935fe0",
        0x368a285:"call 0x458cd30",0x368a4b4:"call 0x458cd30",
        0x3689bf8:"call 0x4590880",0x3689ee2:"call 0x4590880",
        0x368a4c6:"shl r12, 5",0x368a4ca:"lea rsi, [r12 + r12*2]",
        0x3689ef4:"shl rbp, 5",0x3689ef8:"lea rsi, [rbp*2]",0x3689f00:"add rsi, rbp",
        0x458cd89:"add rdi, 0x20",0x458cda6:"lea r12, [rdi + 0x60]",
        0x458cdd6:"lea r15, [rdi + 0x60]",
        0x452ef75:"jae 0x452efc3",0x452ef7b:"imul rsi, rax, 0x68",
        0x452f017:"je 0x452f063",0x452f01d:"shl rax, 3",0x452f021:"lea rsi, [rax + rax*8]",
        0x452ddd5:"jae 0x452de23",0x452dddb:"shl rsi, 5",
        0x452de2d:"cmp qword ptr [rbx + 0x20], rax",0x452de31:"jne 0x452dea3",
        0x452deac:"ret",
    }
    for va,line in expected.items():
        i = c[va]
        assert (i.mnemonic+" "+i.op_str).rstrip() == line, hex(va)
    got = [0x368a4d0,0x3689f05,0x452ef81,0x452f030,0x452dde1]
    for va in got:
        i = c[va]
        assert i.address+i.size+i.disp == 0x64df4a0
        assert i.bytes[:2] == (b'\xff\x25' if va == 0x452f030 else b'\xff\x15')
    return list(expected)+got


sites = check(code)
for va in sites:
    changed = bytearray(code[va].bytes)
    changed[-1] ^= 1
    mutant = next(cs.disasm(bytes(changed),va),None)
    if mutant is not None:
        try:
            check({**code,va:mutant})
        except AssertionError:
            continue
        raise ValueError(hex(va))
print("rejected bit flips",len(sites))
