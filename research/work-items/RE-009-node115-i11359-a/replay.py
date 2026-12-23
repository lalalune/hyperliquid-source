# SPDX-License-Identifier: MIT
import hashlib
import struct
import subprocess
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

here = Path(__file__).resolve().parent
binary = Path('artifacts/node/115/hl-node')
digest = hashlib.sha256(binary.read_bytes()).hexdigest()
if digest != 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301':
    raise ValueError(digest)
print('target', digest)
bounds = {0x26a3610:0x26a392c, 0x1b44f30:0x1b463a7, 0x199ce60:0x19a2806,
          0x17fbb40:0x17fbb9d, 0x18be120:0x18be1ba, 0x18a1190:0x18a11ce,
          0x2cc1120:0x2cc971b, 0x25d3f20:0x25d4cab}
with open('work/index/node-115-fde.tsv') as f:
    indexed = {int(a,16):int(b,16) for a,b,*_ in (line.split() for line in list(f)[1:])}
cs = Cs(CS_ARCH_X86, CS_MODE_64)
ins = {}
with binary.open('rb') as f:
    elf = ELFFile(f)
    def read(addr, size):
        f.seek(next(elf.address_offsets(addr, size)))
        return f.read(size)
    for a,b in bounds.items():
        if indexed.get(a) != b:
            raise ValueError(hex(a))
        print('FDE',hex(a),hex(b))
        if a not in (0x199ce60,0x25d3f20):
            for va,n,op,args in cs.disasm_lite(read(a,b-a),a):
                ins[va] = (op+' '+args).strip()
            if va+n != b:
                raise ValueError(hex(va))
    for marker, dest in [(220,0x1b45a0e),(221,0x1b459c0)]:
        base = 0x57834c
        target = base + struct.unpack('<i',read(base+4*marker,4))[0]
        print('dispatch',hex(marker),hex(target))
        if target != dest:
            raise ValueError(target)

# Selected instruction records, compared in full with the retained trace.
for lo,hi in [
    (0x26a3874,0x26a38eb),(0x26a3849,0x26a3857),(0x26a385e,0x26a386f),
    (0x26a37dc,0x26a3807),(0x1b44f7d,0x1b4500a),
    (0x1b459c0,0x1b459e2),(0x1b45a0e,0x1b45a36),(0x1b45a4d,0x1b45a5f),
    (0x1b45846,0x1b458c3),(0x1b458fa,0x1b45900),(0x1b45ebc,0x1b45ee5),
    (0x17fbb8f,0x17fbb9c),(0x18be19d,0x18be1ab),
    (0x1b45aac,0x1b45b0d),(0x1b45bb5,0x1b45bd9),(0x18a1194,0x18a11ad),
    (0x1b46059,0x1b46077),(0x2cc1249,0x2cc1253),(0x2cc15ba,0x2cc15de)]:
    if lo not in ins or hi not in ins:
        raise ValueError(hex(lo),hex(hi))
    for addr in sorted(k for k in ins if lo <= k <= hi):
        print(f'{addr:x} {ins[addr]}')

def imm(addr):
    return int(ins[addr].split(', ')[-1],0)

depth = imm(0x26a3897)-1
one = imm(0x1b45af4)
success = imm(0x1b45b05)
if success != imm(0x26a38af):
    raise ValueError('reader tag')
excess = f'{imm(0x1b45bb5)}/{imm(0x1b45bbd)}'
cases = []
def case(data, ok, tag, tail=0, visited=False, owned=False, forwarded=False):
    cases.append((f'{int(ok)} {data.hex()}',
                  f'{tag} {tail} {depth if visited else 0} {int(owned)} {4294967301 if forwarded else 0}'))

case(b'',False,imm(0x1b44fba))
for marker in [0xdc,0xdd]:
    for size in range(imm(0x1b45a16 if marker==220 else 0x1b459c8)):
        case(bytes([marker])+b'\xff'*size,False,imm(0x1b45a5c))
for marker in (0x8f,0xa0,0xdb,0xde):
    case(bytes([marker]),False,'other')
for count in [*range(16),16,255,256,65535,65536,1<<24,0xffffffff]:
    headers = [struct.pack('>BI',221,count)]
    if count <= 65535:
        headers.append(struct.pack('>BH',220,count))
    if count < 16:
        headers.append(bytes([0x90+count]))
    for h in headers:
        if not count:
            case(h+b'X',True,imm(0x18be19d),1)
            continue
        case(h,False,6,0,True)
        for suffix in (b'',b'\xc1\x91'):
            case(h+b'X'+suffix,True,success if count==one else excess,
                 len(suffix),True,True,count==one)

out = Path('work/i11359-a')
out.mkdir(exist_ok=True)
exe = out/'probe'
subprocess.run(['rustc','+1.95.0','--edition=2024',here/'probe.rs','-o',exe],check=True)
actual = subprocess.run([exe],input=''.join(row+'\n' for row,_ in cases),
                        text=True,capture_output=True,check=True).stdout.splitlines()
print('child_ok hex | expected tag remaining depth drops height | Rust')
for (row,expected),got in zip(cases,actual,strict=True):
    print(row,'|',expected,'|',got)
    if expected != got:
        raise ValueError(row)
print('PASS',len(cases))
