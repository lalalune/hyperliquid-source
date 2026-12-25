import hashlib
import runpy
import sys
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile

sha = lambda data: hashlib.sha256(data).hexdigest()
path = Path("artifacts/node/115/hl-node")
data = path.read_bytes()
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert sha(data) == digest and capstone.__version__ == "5.0.7"
print("RE-010 Linux x86-64 #115", digest)
support = runpy.run_path("research/work-items/RE-001-node115-registry-row-labels/verify.py")
image = support["Image"](data)
_, records = support["eh_frame_records"](data, image.sections)
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

def dump(addr, body):
    ins = list(decoder.disasm(body, addr))
    assert sum(i.size for i in ins) == len(body)
    print(hex(addr), len(body), sha(body))
    for i in ins:
        print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())

def check(addr, body, want):
    i = next(decoder.disasm(body, addr))
    return i.mnemonic + " " + i.op_str == want

for lo, hi, ranges in [
 (0x23e33b0,0x23e3674,[(0x23e350e,0x23e3526)]),
 (0x23f64c0,0x23f6671,[(0x23f64c0,0x23f6671)]),
 (0x22bb2f0,0x22bb871,[(0x22bb48f,0x22bb529),(0x22bb68f,0x22bb6ca)]),
 (0x22ba390,0x22bad85,[(0x22ba5a3,0x22ba5cc),(0x22ba617,0x22ba62d),
                       (0x22ba69b,0x22ba6fe),(0x22ba72c,0x22ba735),
                       (0x22ba7a0,0x22ba7a3),(0x22ba9ea,0x22baa13),
                       (0x22baa62,0x22baae3),(0x22bab55,0x22bab61)]),
 (0x2389d20,0x2389f39,[(0x2389d20,0x2389f39)])]:
    assert [r["end"] for r in records if r["start"]==lo]==[hi]
    print("FDE",hex(lo),hex(hi))
    for a,b in ranges:
        dump(a,image.get(a,b-a))

for a,want in {
 0x23e3521:"call 0x23f64c0",0x23f64cf:"je 0x23f6523",
 0x23f657d:"call 0x22bb2f0",0x23f665e:"call 0x22ba390",
 0x23f65c4:"imul r14, r11, 0xe0",0x22bb4d1:"cmp byte ptr [rax + 0xc0], 1",
 0x22bb6b6:"cmp byte ptr [rcx + 0xc0], 1",0x22ba5ac:"jae 0x22ba3f0",
 0x22ba5bd:"cmp dword ptr [rax + rdi], 2",0x22ba72f:"add rax, 0xf0",
 0x22ba6e6:"lea rcx, [rax + 0xe0]",0x2389ee9:"imul rcx, rcx, 0xd8"
}.items():
    raw=next(decoder.disasm(image.get(a,15),a)).bytes
    assert check(a,raw,want),want
    raw[-1]^=1
    assert not check(a,raw,want)
    print("reject",hex(a),raw.hex(),want)

def probe(file):
    with open(file,"rb") as stream:
        elf=ELFFile(stream)
        code=elf.get_section_by_name(".text.build").data()
        rel=elf.get_section_by_name(".rela.text.build")
        fields=[(r["r_offset"],r["r_info_type"],r["r_addend"]) for r in rel.iter_relocations()]
        return code,fields

first,second=map(probe,sys.argv[1:])
assert first==second
body,fields=first
print("probe twice",fields)
dump(0,body)
assert len(body)==434
print('{"target":433,"probe":434,"comparison":"extent-mismatch","credit":0}')
