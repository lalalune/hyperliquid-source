"""Static #115 dispatch-table replay at original ELF virtual addresses."""
import hashlib
import pathlib
import struct
import subprocess
import sys
import capstone

elf = pathlib.Path("artifacts/node/115/hl-node")
data = elf.read_bytes()
sha = hashlib.sha256(data).hexdigest()
assert sha == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(sha, sys.version, capstone.__version__)
frames = subprocess.check_output(["readelf", "-wf", elf], text=True).splitlines()
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
ins = {}
for a,b in [(0x5ab5be0,0x5ab6cdc),(0x5ab6ce0,0x5ab6deb)]:
    row, = [r for r in frames if "FDE cie=" in r and f"pc={a:016x}..{b:016x}" in r]
    print(row)
    for i in md.disasm(data[a-4096:b-4096],a):
        ins[i.address] = i
        if any(lo<=i.address<hi for lo,hi in [
            (0x5ab5c00,0x5ab5c17),(0x5ab5d44,0x5ab5d69),(0x5ab5d96,0x5ab5dcf),
            (0x5ab66b2,0x5ab6883),(0x5ab6ae5,0x5ab6af1),(0x5ab6d0e,0x5ab6d63),
            (0x5ab6a08,0x5ab6a32),(0x5ab603b,0x5ab605d)]):
            print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
    assert i.address+i.size==b

for pc,offset,init,resume in [
    (0x5ab5c07,0x2e1,0x5ab5c17,0x5ab5d44),
    (0x5ab5d59,0x2d8,0x5ab5d69,0x5ab5d96),
    (0x5ab5dbf,0x2d2,0x5ab5dcf,0x5ab66b2),
    (0x5ab670b,0x218,0x5ab671b,0x5ab6755),
    (0x5ab6766,0x1f8,0x5ab6776,0x5ab6ae5)]:
    load, = [i for i in ins.values() if pc-24<=i.address<pc and i.mnemonic=="movzx"]
    assert load.disp==offset
    i = ins[pc]
    assert i.mnemonic=="lea" and i.op_str.startswith("rcx, [rip")
    table = pc+i.size+i.disp
    for expected in ["movsxd rax, dword ptr [rcx + rax*4]","add rax, rcx","jmp rax"]:
        i = ins[i.address+i.size]
        assert i.mnemonic+" "+i.op_str==expected
    raw = data[table:table+16]
    def decode(block):
        return [table+v for v in struct.unpack("<4i",block)]
    targets = decode(raw)
    assert all(t in ins for t in targets)
    assert targets[0]==init and targets[3]==resume
    print(hex(offset),hex(table),raw.hex(),*[hex(t) for t in targets])
    assert decode(raw[:12]+raw[:4])[3]!=resume
    print("rejected state 3 redirected to state 0")
for pc,arg in [(0x5ab6d0e,"rax, 0x401"),(0x5ab6d2c,"r8w, -2"),
               (0x5ab6d5e,"0x5ab5be0"),(0x5ab67ec,"0x5cdfc90"),
               (0x5ab6ae5,"rcx, qword ptr [rbx + 0x210]"),(0x5ab6aec,"0x5ab67b7")]:
    assert ins[pc].op_str==arg
assert ins[0x5ab6796].mnemonic=="lock add"
