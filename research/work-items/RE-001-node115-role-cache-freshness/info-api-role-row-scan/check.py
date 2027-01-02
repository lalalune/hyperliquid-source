"""Specific static transfer rules for the row destructor, synthetic offsets only."""
import capstone as cs
import hashlib
import subprocess
import sys
from pathlib import Path

def digest(b):
    return hashlib.sha256(b).hexdigest()

node = Path('artifacts/node/115/hl-node')
elf = node.read_bytes()
if not (__debug__ and digest(elf)=='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'):
    raise AssertionError()
print('RE-012 Linux x86-64 #115',digest(elf),sys.version.split()[0],cs.__version__)
base,end = 0x4ecece0,0x4ecee4a
row, = [x for x in subprocess.check_output(['readelf','-wf',node],text=True).splitlines()
        if f'pc={base:016x}..{end:016x}' in x]
print(row)
body = elf[base-4096:end-4096]
if not (digest(body)=='19f4243c31a657a5356b66a799339340931ca72bcdafc5d48f77673d7f46e75d'):
    raise AssertionError()
print(digest(body),body.hex())
md = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
md.detail = True
code = {i.address-0x4ece000:i for i in md.disasm(body,base)}
def field(pc,mnemonic,mem=False):
    x = code[pc]
    if not (x.mnemonic==mnemonic):
        raise AssertionError()
    op = x.operands[-1]
    if not (op.type==(cs.CS_OP_MEM if mem else cs.CS_OP_IMM)):
        raise AssertionError()
    print(hex(x.address),x.bytes.hex(),x.mnemonic,x.op_str)
    return op.mem.disp if mem else op.imm

MAX = 2**64-1
early = field(0xcf7,'cmp') & MAX
shift = field(0xd5b,'shl')
offset = field(0xd64,'mov',True)
size = field(0xd68,'mov')
step = field(0xd86,'add')
width = field(0xd8d,'add')
invert = field(0xd95,'xor')
late = field(0xda8,'cmp') & MAX
extra = field(0xdb2,'lea',True)
fill = field(0xdbb,'mov')
small = field(0xdc9,'cmp')
bits = field(0xdd6,'shr')
align = field(0xdda,'and')
sentinels = [(field(a,'mov',True),field(b,'mov')) for a,b in [(0xdfd,0xe08),(0xe12,0xe16)]]
if not (code[0xd2e].mnemonic==code[0xd91].mnemonic=='pmovmskb'):
    raise AssertionError()
if not (code[0xd50].mnemonic=='tzcnt' and code[0xd79].op_str=='ax, ax'):
    raise AssertionError()
if not (field(0xd77,'je')==field(0xd2c,'je')==0x4eced9e):
    raise AssertionError()
if not (field(0xd9a,'je')==0x4eced80):
    raise AssertionError()
if not (field(0xcfb,'je')==0x4ecee30 and field(0xdac,'jae')==0x4ecee3d):
    raise AssertionError()
if not (elf[0x649d610-8192+8:0x649d630-8192]==bytes(24)):
    raise AssertionError()

def oracle(case, fault=''):
    mask,left,ctrl = case
    events = []
    def output(m,n,g):
        return f'{m} {n} {g} {ctrl.hex()} '+','.join(events)
    if mask==early:
        events.append('original')
        return output(mask,left,91)
    group = 0
    while left:
        if not (group+width<=len(ctrl)):
            raise AssertionError()
        signs = sum((x>>7)<<i for i,x in enumerate(ctrl[group:group+width]))
        lanes = signs ^ invert
        if fault=='high': lanes |= 1
        while lanes and left:
            lane = (lanes & -lanes).bit_length()-1
            addr = (group//width)*step - (lane<<shift) + offset
            events.append(f'{addr}:{size}')
            lanes &= lanes-1
            left -= 1
        group += width
    growth = 0
    if mask:
        if mask>=late:
            events.append('detached')
            return output(0,0,0)
        n = mask+extra
        if not (n<=len(ctrl)):
            raise AssertionError()
        if fault=='short': n-=1
        ctrl = bytes([fill])*n + ctrl[n:]
        growth = mask if mask<small else ((mask+1)&align)-((mask+1)>>bits)
    events.append(f'restore:{growth}')
    for addr,sz in (sentinels[::-1] if fault=='swap' else sentinels):
        events.append(f'{addr}:{sz}')
    return output(mask,0,growth)

def cases():
    # 32 buckets, mirror the first group after the controls. Leave a guard.
    for pattern in range(65536):
        first = bytes(i if pattern>>i&1 else 128 for i in range(16))
        yield 31,pattern.bit_count(),first+bytes([255])*16+first+b'Z'
    for n in (4,8,16,32,64,128):
        for idx in range(n):
            tags = bytearray([254]*n)
            tags[idx] = 127
            yield n-1,1,bytes(tags)+bytes([128])*16+b'Z'
    tags = bytes([255])*32+bytes([128,0,254,127])*8+bytes([128])*16+b'Z'
    for left in (0,1,2,15,16):
        yield 63,left,tags
    for mask in (0,MAX,MAX-1,MAX-16):
        yield mask,0,bytes([255])*16+b'Z'

fixtures = list(cases())
inputs = ''.join(' '.join(map(str,[m,n,*t]))+'\n' for m,n,t in fixtures).encode()
expected = [oracle(c) for c in fixtures]
print('fixtures',len(fixtures),digest(inputs))
for i in (0,1,32768,65535,65536,*range(len(fixtures)-9,len(fixtures))):
    print(i,expected[i])
for path in sys.argv[1:]:
    result = subprocess.check_output([path],input=inputs)
    actual = result.decode().splitlines()
    if not (len(actual)==len(expected)):
        raise AssertionError()
    for i,(x,y) in enumerate(zip(expected,actual)):
        if not (x==y):
            raise AssertionError((i,x,y))
    print(Path(path).name,len(actual),digest(result))
    for fault in ('high','short','swap'):
        mismatches = sum(oracle(case,fault)!=actual[i] for i,case in enumerate(fixtures))
        print(fault,mismatches)
        if not (mismatches):
            raise AssertionError()
if not (len(sys.argv)==3):
    raise AssertionError()
