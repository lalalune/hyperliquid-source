"""Static ELF checks and reconstructed Rust comparison, run at repository root."""
from pathlib import Path
from collections import Counter
import sys, json, struct, math, subprocess as sp, tempfile, capstone
q=Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0,str(q.parent/'perp-wire-grid'))
from check import elf, md, assets
print('capstone',capstone.__version__)

def decode(start,*ranges):
    end=elf.ends[start]
    body=elf.read(start,end-start)
    code={i.address:i for i in md.disasm(body,start)}
    assert sum(i.size for i in code.values())==len(body)
    print('FDE',hex(start),hex(end),elf.sha(body))
    for i in code.values():
        if not ranges or any(a<=i.address<b for a,b in ranges):
            print(hex(i.address),i.bytes.hex(),i.mnemonic,*([i.op_str] if i.op_str else []))
    return code

def rip(i):
    return i.address+i.size+int.from_bytes(i.bytes[-4:],'little',signed=True)

def slot(i,target):
    va=rip(i)
    print(hex(i.address),hex(va),'RELATIVE',hex(elf.rel[va]))
    assert elf.rel[va]==target

caller=decode(0x28946b0,(0x28946c1,0x28946d4),(0x28947ab,0x28947c5),
    (0x2894980,0x2894a0c),(0x2894ae9,0x2894b1b),(0x2894bd7,0x2894c1d),
    (0x2894c70,0x2894cf3),(0x2894d54,0x2894e4b),(0x2894eb5,0x2894f2e))
assert caller[0x28949db].op_str=='0x25da0b0'
decode(0x25da0b0,(0x25da0b0,0x25da0c7),(0x25da1a6,0x25da1d6))
assert caller[0x2894df8].op_str=='0x2c6f290'
decode(0x2c6f290)
slot(caller[0x2894e3c],0x4488300)
band=decode(0x4488300)
slot(band[0x448831b],0x421a520)
ex=decode(0x421a520)
parts=[elf.read(rip(i),16) for i in ex.values() if i.mnemonic=='pcmpeqb']
assert len(parts)==16 and all(p[4:]==bytes(12) for p in parts[::2])
keys=[b+a[:4] for a,b in zip(parts[::2],parts[1::2])]
for key in keys: print('exempt',key.hex())
for addr,val in [(0x448836b,-1.),(0x448839d,1.),(0x44883cf,100.)]:
    va=rip(band[addr])
    data=elf.read(va,8)
    print(hex(va),data.hex())
    assert struct.unpack('<d',data)[0]==val
assert caller[0x2894e06].bytes.hex()=='80f102'
assert caller[0x2894cbe].op_str=='r9, qword ptr [rsp + 0x50]'
assert caller[0x2894cea].op_str=='qword ptr [rsp + 0x28], r9'
assert caller[0x2894e37].op_str=='r9, qword ptr [rsp + 0x28]'
assert band[0x4488389].mnemonic=='jbe' and band[0x44883cd].mnemonic=='jae'
corpus=q.parent.parent/'RE-001-mixed-tuple-threshold-115'
def load(name,h):
    data=(corpus/(name+'.jsonl')).read_bytes()
    assert elf.sha(data)==h
    print(name,h)
    return list(map(json.loads,data.splitlines()))
inputs=load('inputs','88744406c22f558845eac5d3d6223e4947927d5b80b33c2ec9e72c70f199c6ab')
answers=load('expected','fedd92852934fddb4b4cd1459bc34ec8f2a1def6e4879c96f49144756c9c6a0a')
def bits(v):return int.from_bytes(struct.pack('<d',v),'little')
rows=[]
want=[]
def case(fields,al,sel,route,px,lots,tr,oracle,p,key=bytes(20),prior=None):
    rows.append(' '.join(map(str,[key.hex(),*fields,sel,route,px,lots,tr,oracle,bits(p)]))+'\n')
    result=prior
    if not result:
        if al!=2 and (route or sel):
            result=f'78 {al}'
        else:
            ref=tr if route else oracle
            r=float(px)/float(ref)-1 if ref else math.inf
            ok=key in keys or abs(r)<p or (p<1 and r>0 and r<=1/(1-p)-1)
            result='1a2' if ok else f'63 {bits(p*100):016x}'
    want.append(f'{al} {result}')
sample={}
for j,([layout,*fields],al) in enumerate(zip(inputs,answers,strict=True)):
    if layout!=1:continue
    sample[al]=fields
    for route,sel in [(0,0),(0,1),(0,2),(0,3),(1,0),(2,0),(3,0)]:
        case(fields,al,sel,route,100000,j%2,100000,200000,.5,keys[0] if j%3==0 else bytes(20))
for route in range(4):
    for lots in [0,1]:
        for px in [49999,50000,50001,90000,100000,110000,199990,200000,200010]:
            for p in [0.,-.1,.5,math.nextafter(.5,0),math.nextafter(.5,1),1.,math.nan,math.inf]:
                for oracle in [0,100000,500000,2**64-1]:
                    case(sample[2],2,0,route,px,lots,100000,oracle,p,prior='6d' if lots and oracle==2**64-1 else None)
for key in keys:
    for j in range(21):
        k=bytearray(key)
        if j<20:k[j]^=1
        case(sample[2],2,0,0,1,1,0,0,math.nan,bytes(k))
for al in sample:
    for sel,route,px,lots,tr,oracle,tag in [
        (4,0,1,1,0,1,'85'),(1,1,100001,1,100001,2**64-1,'c8 9'),
        (1,0,100001,1,0,2**64-1,'6d'),(1,0,100001,5000000,0,1,'6c'),
        (1,0,100001,0,0,1,'c8 0')]:
        case(sample[al],al,sel,route,px,lots,tr,oracle,0.,prior=tag)
print('expected',len(rows),Counter(want))
data=''.join(rows).encode()
print('inputs',elf.sha(data))
with tempfile.TemporaryDirectory(dir='work') as t:
    tmp=Path(t)
    def run(*args):
        print(' '.join(map(str,args)).replace(t,'TMP'))
        sp.run(args,check=True)
    mixed=Path('src/node115-mixed-tuple-threshold/lib.rs')
    for path in [mixed,assets/'src/lib.rs',assets/'src/perp_admission.rs',Path('src/node115-spot-price-band/lib.rs')]:
        print(path,elf.sha(path.read_bytes()))
    run('rustc','--edition=2021','--crate-name=mixed','--crate-type=rlib','-O',mixed,'-o',tmp/'libmixed.rlib')
    for mode in ['debug','release']:
        lib=tmp/mode
        run('cargo','build','--quiet','--offline','--locked','--manifest-path',assets/'Cargo.toml','--target-dir',tmp,*(['--release'] if mode=='release' else []))
        run('rustc','--edition=2024','-O','--extern',f'mixed={tmp}/libmixed.rlib','--extern',f'node115_assets={lib}/libnode115_assets.rlib','-L',f'dependency={lib}/deps',q/'run.rs','-o',tmp/'run')
        out=sp.check_output([tmp/'run'],input=data)
        for i,(got,w) in enumerate(zip(out.decode().splitlines(),want,strict=True)):
            assert got==w,(i,rows[i],w,got)
        print(mode,len(want),'matched',elf.sha(out))
# Change one assumption at a time in the independent oracle.
import inspect
source=inspect.getsource(case)
for before,after in [('route or sel','sel'),('route or sel','route or sel>1'),
    ('tr if route else oracle','oracle'),('tr if route else oracle','110000 if route==2 else tr if route else oracle'),
    ('abs(r)<p','abs(r)<=p'),('r<=1/','r<1/'),('key in keys','key in keys[:7]'),
    ('bits(p*100)','bits(p)')]:
    assert source.count(before)==1
    altered=[]
    scope=dict(globals(),rows=[],want=altered)
    exec(source.replace(before,after),scope)
    for row,expected in zip(rows,want,strict=True):
        key,*args=row.split()
        sel,route,px,lots,tr,oracle,u=map(int,args[9:])
        p=struct.unpack('<d',u.to_bytes(8,'little'))[0]
        prior=expected[2:] if expected.split()[1] in ['6d','6c','85','c8'] else None
        scope['case']([],int(expected[0]),sel,route,px,lots,tr,oracle,p,bytes.fromhex(key),prior)
    count=sum(a!=b for a,b in zip(out.decode().splitlines(),altered,strict=True))
    print('mutant',before,'=>',after,count)
    assert count
