"""Static arithmetic and data comparison for the two role callers only."""
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
from subprocess import check_output
import re
import sys
import capstone as cs

def run(*cmd):
    return check_output(cmd, text=True)

node = Path('artifacts/node/115/hl-node')
elf = node.read_bytes()
digest = sha256(elf).hexdigest()
if not (__debug__ and digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'):
    raise AssertionError()
print('RE-012 #3921 #115 Linux x86-64', digest, sys.version.split()[0], cs.__version__)
print(run('rustc', '+1.95.0', '-Vv'), run('readelf', '--version').splitlines()[0])
for row in Path('work/index/node-115-fde.tsv').read_text().splitlines():
    if row.split()[:1] in (['0x154c700'], ['0x15516f0'], ['0x25055d0']):
        print(row)
frames = run('readelf', '-wf', node)
for a,b in [(0x154c700,0x154cd0b),(0x15516f0,0x1551dee),(0x25055d0,0x2505b68)]:
    if not (f'pc={a:016x}..{b:016x}' in frames):
        raise AssertionError()
rel = run('readelf','-rW',node)
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True
ins = {}
def show(a,b):
    for i in decoder.disasm(elf[a-4096:b-4096],a):
        ins[i.address] = i
        print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
    if not (i.address+i.size == b):
        raise AssertionError()

def ref(a):
    i = ins[a]
    return i.address+i.size+i.operands[-1].mem.disp

def dest(slot):
    line = re.search(f'^{slot:016x} .*R_X86_64_RELATIVE +([0-9a-f]+)$',rel,re.M)
    print(line[0])
    return int(line[1],16)

sites = []
for base in (0x2aed824,0x2cb8e44):
    show(base,base+44)
    if not (ins[base+39].operands[0].imm == 0x25055d0):
        raise AssertionError()
    label = ref(base+12)
    if not (elf[label:label+28] == b'info_handler_user_role_cache'):
        raise AssertionError()
    addr = ref(base+19)
    path = dest(addr)
    raw = elf[addr-8192:addr-8192+24]
    _,length,line,col = unpack_from('<QQII',raw)
    file = elf[path:path+length]
    print(hex(addr),raw.hex(),sha256(raw).hexdigest(),hex(path),file,sha256(file).hexdigest())
    sites.append((raw,file,path))
if not (sites[0] == sites[1]):
    raise AssertionError()
for a,b in [(0x2505656,0x25056b6),(0x25056d4,0x2505705),(0x2505b01,0x2505b0f),
            (0x154c718,0x154c77a),(0x154c7a0,0x154c81d),(0x154c866,0x154c8fc),
            (0x154c972,0x154c9b1),(0x154cb4a,0x154cb69),
            (0x1551722,0x1551741),(0x1551767,0x15517e1),(0x1551829,0x1551891),
            (0x15518f8,0x1551935)]:
    show(a,b)
if not (dest(ref(0x25056ff)) == 0x154c700 and dest(ref(0x2505b09)) == 0x15516f0):
    raise AssertionError()
if not (ins[0x154c71d].mnemonic == 'lock xadd' and ins[0x154c71d].operands[0].mem.disp+0x154c726 == 0x64ffe58):
    raise AssertionError()
if not (length == 42 and ((length-17)>>4)+1 == 2):
    raise AssertionError()
# One pair of 16-byte lanes, no odd lane. Read constants from both bodies.
mask = (1<<64)-1
def imm(a):
    return ins[a].operands[-1].imm & mask

def projection(addrs, serial):
    salt,x,y,m,k,z,rot,shift = map(imm,addrs)
    def product(p,q):
        hi,lo = divmod(p*q,1<<64)
        return hi ^ lo
    a,b,c,d = unpack_from('<4Q',file)
    u,v = unpack_from('<2Q',file,length-16)
    low = product(x^a,b^salt)^u
    high = product(y^c,d^salt)^v
    r = (product(low,high)^length) + serial*m
    r = ((r*k+line)*m + z*m)&mask
    h = ((r<<rot)|(r>>(64-rot)))&mask
    return f'{line} {serial} {(serial+imm(0x154c718))&mask} {h:016x} {h>>shift}'

create = [0x154c7a0,0x154c7aa,0x154c7b4,0x154c894,0x154c8b8,0x154c8d2,0x154c8e3,0x154c8f8]
drop = [0x1551767,0x1551771,0x155177b,0x1551838,0x1551858,0x1551875,0x1551886,0x155188d]
expected = []
for serial in [0,1,1<<32,1<<63,mask-1,mask]:
    row = projection(create,serial)
    if not (row == projection(drop,serial)):
        raise AssertionError()
    print('static',row)
    expected.append(row)
w = Path('work/role-site')
for mode in ['debug','release']:
    obj = w/mode/'site.o'
    block = run('readelf','-rW',obj).split("'.rela.data.rel.ro.ROLE_SITE'")[1].split('\n\n')[0]
    entry = block.splitlines()[2].split()
    if not (int(entry[0],16)==0 and entry[2]=='R_X86_64_64' and entry[-1]=='0'):
        raise AssertionError()
    print(entry[2],entry[4:])
    for name,target in [('.data.rel.ro.ROLE_SITE',raw),(entry[4],file)]:
        out = w/'data'
        run('objcopy','--dump-section',name+'='+str(out),obj,w/'copy.o')
        data = out.read_bytes()
        print(mode,name,data.hex())
        if not (data == target):
            raise AssertionError()
        for j in range(len(data)):
            bad = bytearray(data)
            bad[j] ^= 1
            if not (bad != target):
                raise AssertionError()
    result = run(w/mode/'site')
    print(mode,result)
    if not (result.splitlines()==expected):
        raise AssertionError()
bad = run(w/'column').splitlines()
if not (len(bad)==6 and all(a.split()[3]!=b.split()[3] for a,b in zip(expected,bad))):
    raise AssertionError()
print('column substitution changed 6/6 probes',bad)
