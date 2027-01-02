"""Static branch and control-mask oracle for the role context destructor."""
import capstone as cs
from hashlib import sha256
from pathlib import Path
import re
from subprocess import check_output
import sys

node = Path('artifacts/node/115/hl-node')
elf = node.read_bytes()
digest = sha256(elf).hexdigest()
if not (__debug__ and digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'):
    raise AssertionError()
print('RE-012 #3921 #115 Linux x86-64',digest,sys.version.split()[0],cs.__version__)
print(check_output(['rustc','+1.95.0','-Vv'],text=True))
print(check_output(['readelf','--version'],text=True).splitlines()[0])
fde = check_output(['readelf','-wf',node],text=True)
for bounds in ['00000000015516f0..0000000001551dee','00000000025055d0..0000000002505b68']:
    row, = [line for line in fde.splitlines() if bounds in line]
    print(row)
rels = check_output(['readelf','-rW',node],text=True)
decoder = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
decoder.detail = True
code = {}
for a,b in [(0x2505b01,0x2505b0f),(0x15516f0,0x1551dee)]:
    data = elf[a-4096:b-4096]
    print(hex(a),len(data),sha256(data).hexdigest())
    for i in decoder.disasm(data,a):
        code[i.address] = i
        print(hex(i.address),i.bytes.hex(),i.mnemonic + (' '+i.op_str if i.op_str else ''))
    if not (i.address+i.size == b):
        raise AssertionError()

def slot(a):
    i = code[a]
    return a+i.size+i.operands[0].mem.disp

for call,callee in [(0x2505b09,'15516f0'),(0x1551922,'bcmp'),(0x1551b54,'bcmp'),
                    (0x1551bab,'bcmp'),(0x1551a0c,'635de30'),(0x1551d1a,'5bb35f0'),
                    (0x1551d9d,'5bb2440')]:
    row = re.search(f'^{slot(call):016x} .*{callee}.*$',rels,re.M)
    print(hex(call),row[0])
if not (slot(0x1551a22)==0x64f0130 and slot(0x1551a46)==0x64f0160):
    raise AssertionError()

def immediate(a):
    return code[a].operands[-1].imm

def branch(a,op,to):
    if not (code[a].mnemonic == op and immediate(a)==to):
        raise AssertionError()

branch(0x155196a,'jne',0x1551a1b)
branch(0x1551a04,'je',0x1551a1b)
branch(0x1551a5f,'je',0x1551dbc)
branch(0x1551ac8,'je',0x1551dbc)
branch(0x1551b74,'je',0x1551bc8)
branch(0x1551bc2,'jne',0x1551ac0)
for j in [0x1551b26,0x1551b2c,0x1551b36]:
    branch(j,'jne',0x1551b80)
for j in [0x1551b83,0x1551b8c,0x1551b97]:
    branch(j,'jne',0x1551ac0)
stride = immediate(0x1551b05)
def offset(a):
    m, = [op for op in code[a].operands if op.type==cs.CS_OP_MEM]
    return stride+m.mem.disp
first = [offset(x) for x in [0x1551b3d,0x1551b28,0x1551b33,0x1551b21]]
second = [offset(x) for x in [0x1551b12,0x1551b17,0x1551b1c,0x1551b0d]]
if not (first==[0,8,16,24] and second==[32,40,48,56]):
    raise AssertionError()
print('pair stride, file/length/line/id offsets',stride,first,second)
branch(0x15519da,'ja',0x15519e5)
branch(0x1551c33,'ja',0x1551aa0)
if not (code[0x15519c1].mnemonic==code[0x1551c16].mnemonic=='bsr'):
    raise AssertionError()
if not (code[0x15519ce].mnemonic==code[0x1551c25].mnemonic=='tzcnt'):
    raise AssertionError()
def constants(addresses):
    return tuple(map(immediate,addresses))
params = constants([0x15519bd,0x15519c5,0x15519c8,0x15519d4,0x15519d6,0x15519e3])
if not (params == constants([0x1551c11,0x1551c1b,0x1551c1f,0x1551c2c,0x1551c2f,0x1551c4d])):
    raise AssertionError()
initial,invert,extra,tomb,threshold,empty = params
print('mask parameters',params)

def erase(c,i):
    prev = (i-16)&63
    def mask(j):
        return sum((v==empty)<<bit for bit,v in enumerate(c[j:j+16]))
    x,y = mask(prev),mask(i)|extra
    # Explicit model assumption for zero source of BSR.
    distance = ((x.bit_length()-1 if x else initial)^invert) + (y&-y).bit_length()-1
    marker = tomb if distance>threshold else empty
    c[i] = c[prev+16] = marker
    return int(marker==empty)

# Entry classes: equal by bytes, wrong line, wrong high ID, short, wrong byte.
# First row and first column of the Cartesian product match. Slot 39 matches too.
c = [71]*25+[empty]*55
c[28],c[39] = tomb,37
c[64:] = c[:16]
growth = 29
for idx in [0,1,2,3,4,5,10,15,20,39]:
    growth += erase(c,idx)
pairs = f'pairs 16 {growth} ['+', '.join(f'{v:02x}' for v in c)+']'
expected = []
for cap in [None,0,28,1<<63]:
    if cap is None:
        expected.append('primary 1 55 71 None')
    else:
        release = f'Some({cap})' if (2*cap)%(1<<64) else 'None'
        expected.append('primary 0 56 255 '+release)
    expected.append(pairs)
for i in (0,15,16,63):
    for left in range(17):
        for right in range(1,17):
            c = [empty]*80
            for t in range(-left,right):
                c[(i+t)&63] = tomb
            c[i] = 71
            c[64:] = c[:16]
            growth = 56-left-right+erase(c,i)
            expected.append(f'{i} {left} {right} {c[i]} 0 {growth}')
for mode,count in [('debug',0),('release',0),('one',4),('threshold',68)]:
    out = check_output([Path('work/role-erase')/mode],text=True)
    actual = out.splitlines()
    if not (len(actual)==len(expected)):
        raise AssertionError()
    errors = [(k,a,b) for k,(a,b) in enumerate(zip(expected,actual)) if a!=b]
    print(mode,len(actual),sha256(out.encode()).hexdigest(),'mismatches',len(errors),errors[:1])
    if mode=='debug':
        print(*actual[:8],sep='\n')
        print(*[x for x in actual[8:] if x.startswith(('0 0 15 ','0 0 16 ','63 16 16 '))],sep='\n')
    if not (len(errors)==count):
        raise AssertionError()
    if mode in ('one','threshold'):
        changed = {k for k,a,b in errors}
        wanted = {1,3,5,7}
        if mode=='threshold':
            for k,s in enumerate(expected[8:],8):
                _,left,right,*_ = map(int,s.split())
                if left+right==16:
                    wanted.add(k)
        if not (changed==wanted):
            raise AssertionError()
