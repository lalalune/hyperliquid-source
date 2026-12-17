"""Static #115 operands, unbounded integer reference and diagnostic traces."""
from pathlib import Path
from struct import pack, unpack_from
from collections import Counter
from hashlib import sha256
import json, sys
here = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0,str(here.parent/'grouped-flat'))
from check import compare, records, elf, src
ranges = [(0x446bdd0,0x446bf59),(0x421a520,0x421a67b),
          (0x3beb980,0x3bebd62),(0x448b800,0x448b967)]
records(ranges+[(0x2b91f90,0x2b92582)],
        [(0x64e5078,0x446bdd0),(0x64e5ae8,0x421a520),(0x64e6d20,0x3beb980),
         (0x64e95d8,0x448b800),(0x64e4ea8,0x4524e40)],
        [(0x2b9205a,0x2b92084)]+ranges)
for a,b in ranges:
    print(json.dumps(dict(va=hex(a),size=b-a,target_sha256=sha256(elf[a-4096:b-4096]).hexdigest())))
base=0x7cf4cc
assert base+unpack_from('<i',elf,base+16)[0]==0x448b868
print('jump',elf[base:base+20].hex())
special=[]
for va in [0x421a529,0x421a558,0x421a585,0x421a5b2,0x421a5df,0x421a608,0x421a631,0x421a65a]:
    def operand(pc):
        addr=pc+8+unpack_from('<i',elf,pc-4096+4)[0]
        print(hex(pc),hex(addr),elf[addr:addr+16].hex())
        return elf[addr:addr+16]
    tail=operand(va)
    assert tail[4:]==bytes(12)
    special.append(operand(va+8)+tail[:4])
assert len(set(special))==8
S=1<<63
marks=[1,2,-1,S-1,0]
image=b''.join(pack('<32xq56x',v) for v in marks)
inputs,outputs=[],[]
def case(addr,seed,cap,reserve,rows):
    data=[pack('<QII8xq40x',*r).hex() for r in rows]
    inputs.append(' '.join(map(str,[addr.hex(),seed,cap,reserve,image.hex(),*data]))+'\n')
    trace=[]
    def expected():
        accum=[seed,0,0]
        for k,t,d,q in rows:
            if t:continue
            i=k%10000
            if i>=len(marks):return f'Err(Bounds({i}))'
            x=marks[i]*q
            if marks[i]<0 or not -S<=x<S:return 'Err(Product)'
            if not cap*d:return 'Err(Division)'
            for j,(v,event) in enumerate(zip([x,abs(x)//min(cap,d),abs(x)],['Value','Required','Magnitude'])):
                z=accum[j]+v
                lo=-S if j==0 else 0
                hi=S-1 if j==0 else 2*S-1
                if z<lo or z>hi:trace.append(event)
                accum[j]=min(hi,max(lo,z))
        value,cost,_=accum
        if cost>=S:return 'Err(Requirement)'
        if value-cost < -S:trace.append('Difference')
        held=0
        if addr not in special:
            trace.append('Read')
            held=reserve or 0
        return f'Ok({max(0,value-cost-held)})'
    result=expected()
    outputs.append(' '.join(trace+[result]))
for addr in special:
    case(addr,100,0,99,[])
    for bit in range(160):
        case((int.from_bytes(addr,'little')^(1<<bit)).to_bytes(20,'little'),100,0,99,[])
for seed in [-S,-1,0,301,S-1]:
 for cap in [0,1,2,255]:
  for held in [None,1,2*S-1]:
   for rows in [[],[(10001,0,300,90)],[(9,256,0,1),(3,1,0,2)],[(0,0,0,1)],
                [(9,0,0,1)],[(2,0,1,0)],[(3,0,0,2)],[(4,0,2,-S)],
                [(0,0,2,-S)],[(0,0,255,-S)]*3,[(3,0,255,1)]*4,
                [(3,0,255,1),(0,0,3,-17)],[(1,0,2,-1)],[(0,0,2,-S),(0,0,2,-S),(9,0,0,0)]]:
    case(bytes(20),seed,cap,held,rows)
print(json.dumps(Counter(t for out in outputs for t in out.split() if not t.startswith('Ok'))))
print(sha256(Path('src/node115-margin-range/position-modes/src/lib.rs').read_bytes()).hexdigest())
compare(here,src/'reserve_fold.rs',dict(selection=src/'selection.rs',quantity_source=Path('src/node115-quantity-source/lib.rs')),inputs,outputs,[
 ('p[..4] != [0; 4]','p[0] != 0'),('key % 10000','key % 9999'),
 ('min(u32::from(cap))','max(u32::from(cap))'),('price < 0','price == 0'),
 ('value.saturating_add','value.wrapping_add'),('Event::Magnitude,','Event::Required,'),
 ('i64::MIN','i64::MAX'),('SPECIAL.contains','SPECIAL[..7].contains'),
 ('saturating_sub(held)','wrapping_sub(held)')])
