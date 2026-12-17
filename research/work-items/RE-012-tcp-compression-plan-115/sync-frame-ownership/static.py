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
start,end=0x2b7a290,0x2b7b523
row,=[r for r in frames.splitlines() if "FDE cie=" in r and
      f"pc={start:016x}..{end:016x}" in r]
print(row)
for i in cs.disasm(data[start-4096:end-4096],start):
    ins[i.address]=i
    if any(a<=i.address<b for a,b in [(0x2b7a2ca,0x2b7a34f),(0x2b7a4b2,0x2b7a4c4),
                                      (0x2b7a68a,0x2b7a6db),(0x2b7a702,0x2b7a7ca)]):
        print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
assert i.address+i.size==end
rows=subprocess.check_output(['readelf','-Wr',elf],text=True).splitlines()
for pc,slot,target in [(0x2b7a709,0x64df480,'6355830'),(0x2b7a79e,0x64df508,'memcpy@GLIBC_2.14')]:
    code=ins[pc].bytes
    assert code[:2]==b'\xff\x15' and pc+6+struct.unpack('<i',code[2:])[0]==slot
    row,=[r for r in rows if r.startswith(f'{slot:016x} ')]
    print(row)
    assert target in row.split()
for pc,value in [(0x2b7a349,'0x2b7a4b2'),(0x2b7a4bf,'0x2b7a6a9'),
                 (0x2b7a783,'r12d, 5'),(0x2b7a78c,'0x2b7a7a4')]:
    assert ins[pc].op_str==value
    code=bytearray(ins[pc].bytes)
    code[-1]^=1
    assert next(cs.disasm(code,pc)).op_str!=value
    print('rejected',hex(pc),code.hex())
