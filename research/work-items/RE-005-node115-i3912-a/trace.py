"""Offline checks for OrderWireSerde's optional trailing field."""
import csv
import hashlib
import struct
import sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_REG_RIP
from elftools.elf.elffile import ELFFile

if not __debug__:
    sys.exit("assertions required")
f = open("artifacts/node/115/hl-node", "rb")
digest = hashlib.file_digest(f, "sha256").hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
elf = ELFFile(f)
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
with open("work/index/node-115-fde.tsv") as idx:
    rows = {int(r["start_va"], 16): r for r in csv.DictReader(idx, delimiter="\t")}

def read(va, n):
    off, = elf.address_offsets(va, n)
    f.seek(off)
    return f.read(n)

def body(va, n, flip=None):
    row = rows[va]
    assert row["section"] == ".text" and int(row["end_va"], 16) == va+n
    loc = int(row["fde_va"], 16)+8
    rel, span = struct.unpack("<iI", read(loc, 8))
    assert (loc+rel, span) == (va, n)
    data = bytearray(read(va, n))
    if flip is not None:
        data[flip] ^= 1
    return {i.address-va: i for i in md.disasm(bytes(data), va)}

def ins(code, off, expected):
    i = code[off]
    assert i.mnemonic+" "+i.op_str == expected, (hex(i.address), i.mnemonic, i.op_str, expected)

def ref(i):
    m = i.operands[-1].mem
    assert m.base == X86_REG_RIP
    return i.address+i.size+m.disp

def trace(a, b, c, corruption=(None, None)):
    def get(va, n):
        return body(va, n, corruption[1] if corruption[0] == va else None)
    p, q, r = get(a,1197), get(b,447), get(c,297)
    ins(p,181,"movzx r15d, byte ptr [rsp + 0xc6]")
    ins(p,190,"lea r12, [r15 + 6]")
    ins(p,724,"test r15b, r15b")
    ins(p,727,f"je {a+771:#x}")
    ins(p,729,"lea r8, [rsp + 0xc6]")
    key = ref(p[737])
    assert read(key,1) == b"c"
    ins(p,754,"mov ecx, 1")
    ins(p,759,f"call {b:#x}")
    ins(q,20,"cmp byte ptr [r8], 1")
    ins(q,24,f"jne {b+89:#x}")
    ins(q,32,"inc r8")
    name = ref(q[35])
    assert read(name,5) == b"Cloid"
    ins(q,47,"mov edx, 5")
    ins(q,55,f"call {c:#x}")
    ins(q,60,"cmp byte ptr [rsp + 8], 0x1c")
    ins(q,89,"mov byte ptr [rsp + 8], 0xe")
    ins(q,151,"mov byte ptr [rsp + 8], 0xf")
    ins(q,345,"inc r12")
    ins(r,51,"mov esi, 0x22")
    ins(r,56,"mov ecx, 0x10")
    ins(r,64,"xor r8d, r8d")
    assert r[67].mnemonic == "call" and ref(r[67]) == 0x64e4d08
    ins(r,142,"mov byte ptr [rbx], 0xc")
    ins(r,203,"mov byte ptr [rbx], 0x13")
    ins(r,214,"mov qword ptr [rbx + 0x18], rax")
    print(f"{a+759:#x} key={key:#x} -> {b:#x} name={name:#x} -> {c:#x} tags=15/19/12", file=sys.stderr)

chains = [(0x28926d0,0x2512dd0,0x2508880), (0x3be3a60,0x45a7530,0x459ea10),
          (0x51789b0,0x4fee810,0x4fe3da0)]
for chain in chains:
    trace(*chain)
rela = elf.get_section_by_name(".rela.dyn").data()
assert [(t,v) for k,t,v in struct.iter_unpack("<QQq",rela) if k == 0x64e4d08] == [(8,0x2eabb50)]
h = body(0x2eabb50,398)
ins(h,18,"mov word ptr [rdi], 0x7830")
ins(h,52,"test r8b, r11b")
assert ref(h[57]) == ref(h[90]) == 0x455d40
digits = read(0x455d40,16)
assert digits == b"0123456789abcdef"
print("0x64e4d08 -> 0x2eabb50 prefix=0x digits="+digits.decode(),file=sys.stderr)
for a,b,c in chains:
    for va,off in [(a,727),(a,760),(b,48),(b,155),(c,57),(c,205)]:
        try:
            trace(a,b,c,(va,off))
        except AssertionError:
            print(f"rejected bit flip {va+off:#x}", file=sys.stderr)
        else:
            raise AssertionError("missed corruption")
print(digits.decode())
