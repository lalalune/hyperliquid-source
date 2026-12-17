"""Static ELF checks only. Run from the repository root."""
import hashlib
import pathlib
import struct
import subprocess

import capstone

elf = pathlib.Path("artifacts/node/115/hl-node")
data = elf.read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(digest, capstone.__version__)
frames = subprocess.check_output(["readelf", "-wf", elf], text=True)
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
ins = {}
for start, end in [(0x2b7a290,0x2b7b523),(0x141e264,0x141e279),
                   (0x635a7a0,0x635c6c7),(0x635de30,0x635ded5)]:
    row, = [r for r in frames.splitlines() if "FDE cie=" in r and
            f"pc={start:016x}..{end:016x}" in r]
    print(row)
    if start in (0x635a7a0,0x635de30):
        continue
    for i in cs.disasm(data[start-4096:end-4096], start):
        ins[i.address] = i
        if start == 0x141e264 or any(a<=i.address<b for a,b in [
            (0x2b7a398,0x2b7a3b8),(0x2b7a4cb,0x2b7a4d0),
            (0x2b7a583,0x2b7a5dc),(0x2b7a686,0x2b7a6db),
            (0x2b7a9cc,0x2b7a9df),(0x2b7b402,0x2b7b404)]):
            print(hex(i.address),i.bytes.hex(),(i.mnemonic+" "+i.op_str).rstrip())
    assert i.address+i.size==end
relocs = subprocess.check_output(["readelf","-Wr",elf],text=True).splitlines()
for pc,slot,target in [(0x2b7a5b4,0x64df588,0x635a7a0),(0x2b7a9d4,0x64df498,0x141e264),
                       (0x141e273,0x64df490,0x141e251),(0x2b7a6d5,0x64df4a0,0x635de30)]:
    code=ins[pc].bytes
    assert code[:2]==b'\xff\x15' and pc+6+struct.unpack('<i',code[2:])[0]==slot
    row,=[r for r in relocs if r.startswith(f'{slot:016x} ')]
    assert row.split()[2:]==['R_X86_64_RELATIVE',f'{target:x}']
    print(hex(pc),row)
for pc,expected in [(0x2b7a5aa,'jae 0x2b7a5cf'),(0x2b7a5c2,'je 0x2b7a9cc'),
                    (0x2b7a6a4,'mov r12, qword ptr [rsp + 0x58]')]:
    def valid(code):
        i=next(cs.disasm(code,pc))
        return i.mnemonic+' '+i.op_str==expected
    code=bytearray(ins[pc].bytes)
    assert valid(code)
    code[-1]^=8
    assert not valid(code)
    print('rejected',hex(pc),code.hex())
