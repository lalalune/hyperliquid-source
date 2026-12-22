"""Check static witnesses only. No instruction execution."""
from hashlib import sha256
from pathlib import Path
from struct import unpack
import subprocess
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

target = Path('artifacts/node/115/hl-node')
digest = sha256(target.read_bytes()).hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('node115', digest)
stream = target.open('rb')
elf = ELFFile(stream)
def read(va, width):
    stream.seek(next(elf.address_offsets(va, width)))
    return stream.read(width)

bounds = {0x2c46270:0x2c472b3,0x2c4e2c0:0x2c4e548,0x3be5790:0x3be59f9,
          0x14c2c50:0x14c2d82,0x162a290:0x162a42b,0x63efe40:0x63efeb1,0x3bf4fa0:0x3bf511a}
for row in open('work/index/node-115-fde.tsv'):
    if row.startswith('0x'):
        a,b = [int(x,16) for x in row.split()[:2]]
        if a in bounds:
            assert bounds.pop(a)==b
            print(hex(a),hex(b),sha256(read(a,b-a)).hexdigest()[:16])
assert not bounds
slots = {}
for line in subprocess.check_output(['readelf','-rW',str(target)],text=True).splitlines():
    if 'R_X86_64_RELATIVE ' in line:
        fields=line.split()
        if int(fields[0],16) in (0x64e6ac8,0x64e64a0,0x64dffe8,0x64e0fc0,0x64e1890):
            slots[int(fields[0],16)]=int(fields[-1],16)
cs=Cs(CS_ARCH_X86,CS_MODE_64)
cs.detail=True
for site,callee in [(0x2c46432,0x2c4e2c0),(0x2c4e36f,0x3be5790),(0x2c4e413,0x3be5790),
                    (0x2c4e3be,0x3bf4fa0),(0x3be57cb,0x14c2c50),(0x3be580d,0x162a290),(0x3be5867,0x63efe40)]:
    op=next(cs.disasm(read(site,15),site))
    assert op.mnemonic=='call'
    assert (op.operands[0].imm if site==0x2c46432 else slots[site+op.size+op.disp])==callee
    print(hex(site),op.bytes.hex(),'=>',hex(callee))
for site in (0x2c46319,0x2c46320,0x2c4640d,0x2c46412,0x2c4e33b,0x2c4e347,
             0x2c4e38b,0x2c4e38f,0x2c4e444,0x2c4e454,0x2c4e45c,0x2c4e469,
             0x14c2c62,0x14c2c65,0x3be57f9,0x3be5803,0x3be583d,0x3be585f,
             0x3be58a4,0x3bf50b6,0x3bf50c2):
    op=next(cs.disasm(read(site,15),site))
    print(hex(site),op.bytes.hex(),op.mnemonic,op.op_str)
for va,value in [(0x458d50,1e9),(0x459a60,1000.),(0x450e60,0.49999999999999994)]:
    assert unpack('<d',read(va,8))[0]==value
    print(hex(va),read(va,8).hex(),value)
