"""Check packed calendar helper and both timer edges."""
from pathlib import Path
import hashlib
import runpy
import struct
import subprocess as sp
import tempfile

here = Path(__file__).resolve().parent
api = runpy.run_path(str(here.parents[1]/'RE-017-node115-digest-vote-admission/flat-support-replacement/verify.py'))
data = bytearray(api['inputs']())
frames = sp.check_output(['readelf','-wf',api['binary']],text=True)
for a,b in [(0x51520f0,0x51528fb),(0x5afa030,0x5afa1ee),(0x4de0540,0x4de0907),(0x5377df0,0x5378214)]:
    bound = f'pc={a:016x}..{b:016x}'
    assert bound in frames
    print(bound)
section, = [s for s in sp.check_output(['readelf','-WS',api['binary']],text=True).splitlines() if ' .rodata ' in s]
assert int(section.split()[3],16)==int(section.split()[4],16)==0x430400
print(section)

def witness(a,b,digest,code=True):
    offset = 4096 if code else 0
    raw = data[a-offset:b-offset]
    assert hashlib.sha256(raw).hexdigest()==digest
    print(hex(a),hex(b),digest)
    if code:
        api['span'](data,a,b)
    else:
        print(raw.hex())
    return raw

def bind(site, slot, dest):
    call = api['span'](data,site,site+6,False)[0]
    assert call.mnemonic=='call' and site+6+call.operands[0].mem.disp==slot
    assert int(rel[slot],16)==dest
    print(hex(site),hex(slot),hex(dest))

rel={int(t[0],16):t[3] for line in sp.check_output(['readelf','-rW',api['binary']],text=True).splitlines()
     if len(t:=line.split())==4 and t[2]=='R_X86_64_RELATIVE'}
assert 'pc=00000000016290d0..00000000016292fc' in frames
witness(0x16290d0,0x16292fc,'ca0c4f9ba83eb79ccf579c5ea99f4ccf66611d02eff500cd4ea84ef0697db72b')
witness(0x5152268,0x5152293,'c3a3d2d7bc221e7e9842309c7f7a211580fb45e567995f3a487ce11e5d47d37e')
witness(0x51523f3,0x515241e,'6f328515fb49accae5227ed8e5529b4ee770c33c956d6cd447f28a5cf5a3ef72')
for site in [0x5152289,0x5152414]:
    bind(site,0x64e0aa0,0x16290d0)
leaps=witness(0x46bcaa,0x46be3b,'25aaa39a8eb1ce46f7d87855944e78f393cc34f6077d322918ad212015ad9f46',False)
flags=witness(0x46be3b,0x46bfcb,'d4998d79b18634a4227880dc249c5744dc4e028a3829363494a6a3a2e1cc82f4',False)

def packed(y,n):
    return y<<13 | n<<4 | flags[y%400]

def shift(y,n,d):
    if 1<=n+d<=366-((flags[y%400]>>3)&1):
        return packed(y,n+d)
    cycle,r=divmod(y,400)
    carry,day=divmod(365*r+leaps[r]+n-1+d,146097)
    q,rem=divmod(day,365)
    if rem<leaps[q]:
        q-=1
        rem+=365
    year=400*(cycle+carry)+q
    return packed(year,rem-leaps[q]+1) if -262143<=year<=262142 else 0

def differential():
    cases=[]
    expected=bytearray()
    for y in [*range(-200,200),-262143,262142]:
        limit=366-(flags[y%400]>>3)
        for n in range(1,limit+1):
            for d in (-n,limit+1-n,1,146096-n+1 if y==0 else -1,106752,-106752):
                cases.append(f'{packed(y,n)} {d}\n')
                expected.extend(struct.pack('<i',shift(y,n,d)))
    with tempfile.TemporaryDirectory() as tmp:
        lib,exe=Path(tmp)/'libhandoff.rlib',Path(tmp)/'compare'
        rust=['rustc','--edition=2024','-O']
        sp.run([*rust,'--crate-type=rlib','--crate-name=handoff','src/node115-digest-reference-handoff/lib.rs','-o',lib],check=True)
        sp.run([*rust,here/'compare.rs','--extern','handoff='+str(lib),'-o',exe],check=True)
        raw=sp.check_output([exe],input=''.join(cases).encode())
        assert raw==expected
        print(len(cases),'date shifts',hashlib.sha256(raw).hexdigest())
    for table,index in [(flags,0),(flags,399),(leaps,100),(leaps,400)]:
        table[index]^=1
        assert any(struct.pack('<i',shift(y,n,d))!=raw[i*4:i*4+4]
                   for i,row in enumerate(cases)
                   for date,d in [map(int,row.split())]
                   for y,n in [(date>>13,(date>>4)&511)])
        table[index]^=1
        print('differential rejected', 'flags' if table is flags else 'leaps',index)

if __name__=='__main__':
    differential()
