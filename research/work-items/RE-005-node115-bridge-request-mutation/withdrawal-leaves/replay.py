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
rows = [(0x452ef20,0x452f08a),(0x452dd80,0x452deca)]
# call, drain, leaf allocation, terminal size load, terminal zero store
cases = [
    (0x452efb6,0x3909890,0x488,0x119,0x132),
    (0x452f056,0x39114d0,0x328,0x115,0x12e),
    (0x452de16,0x3911120,0x170,0x119,0x132),
    (0x452de96,0x3909ff0,0x10,0x105,0x11e),
]
bounds = rows + [(a,a+(834 if size==16 else 938)) for _,a,size,_,_ in cases]
records("-wf", *(f"pc={a:016x}..{b:016x}" for a,b in bounds))
cs = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
cs.detail = True
code = {}
for a,b in bounds:
    for i in cs.disasm(image[a-4096:b-4096],a):
        code[i.address] = i
        print(hex(i.address),i.bytes.hex(),i.mnemonic, *[i.op_str] if i.op_str else [])
    assert i.address+i.size == b

expected = {}
for site,a,size,load,zero in cases:
    expected.update({
        site:f"call {a:#x}", site+5:"cmp qword ptr [rsp + 0x48], 0",
        site+11:f"jne {site-6:#x}", a+14:"mov rax, qword ptr [rsi + 0x40]",
        a+18:"test rax, rax", a+21:f"je {a+(0x96 if size==16 else 0xa9):#x}",
        a+(23 if size==16 else 27):"dec rax",
        a+load:f"mov eax, {size:#x}", a+load+5:f"mov esi, {size+96:#x}",
        a+load+10:"cmove rsi, rax", a+zero:"mov qword ptr [r13], 0",
        a+(0x259 if size==16 else 0x2a1):"mov qword ptr [r13], r15",
    })
    i = code[a+zero-6]
    assert i.mnemonic == "call" and i.address+i.size+i.disp == 0x64df4a0

for va,line in expected.items():
    i = code[va]
    assert i.mnemonic+" "+i.op_str == line, (hex(va),i.op_str,line)
    mutant = bytearray(i.bytes)
    mutant[-1] ^= 1
    m = next(cs.disasm(bytes(mutant),va),None)
    assert m is None or m.mnemonic+" "+m.op_str != line
print("rejected flips",len(expected))

# Compare complete first-field drain instantiations. Only accept RIP
# references to identical destinations and layout operands at known offsets.
left,right = 0x3909890,0x3911120
masked = raw = 0
for va,i in code.items():
    if not left <= va < left+938:
        continue
    j = code[right+va-left]
    assert i.size == j.size
    raw += sum(x==y for x,y in zip(i.bytes,j.bytes))
    if i.bytes == j.bytes:
        continue
    assert i.bytes[:-4] == j.bytes[:-4]
    if "rip" in i.op_str:
        x,y = [k.address+k.size+k.disp for k in (i,j)]
        assert x == y
        print("same RIP destination",hex(va),hex(x))
    else:
        x,y = [int.from_bytes(k.bytes[-4:],"little") for k in (i,j)]
        assert x-0x488 == y-0x170 in (-8,-6,0,8,96)
        print("layout",hex(va),hex(x),hex(y))
    masked += 4
print("total",938,"raw equal",raw,"masked",masked,"unmasked equal",938-masked)
