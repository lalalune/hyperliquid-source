"""Static normal-path timer oracle. No target code executes."""
import hashlib
import math
from pathlib import Path
import runpy
import struct
import subprocess as sp
import tempfile
from fractions import Fraction

here = Path(__file__).resolve().parent
calendar = runpy.run_path(str(here.parent/'calendar-shift/verify.py'))
witness,bind,shift = (calendar[k] for k in ('witness','bind','shift'))
data = calendar['data']
for lo,hi,digest in [
    (0x162a9a0,0x162ab02,'ade932303d2cb70bf81c37659061e07cc9a312321e7a3fb1b2a3ffdeba5c348b'),
    (0x15ed960,0x15edb81,'5df08bc22d9dc4ca7ada201a6f3772b6c2df78611093e2527f575ae01485c42e'),
    (0x5152173,0x5152268,'0923cde08526b591528cc615f142ba1a0f10b6548496f2e3d411f23c64394074'),
    (0x515231b,0x51523f3,'fe44a606c182696f17f18e00cc770eb64bd2ad2adadb26ba872ebde116383d88')]:
    if lo<0x5000000:
        bound=f'pc={lo:016x}..{hi:016x}'
        assert bound in calendar['frames']
        print(bound)
    witness(lo,hi,digest)
for site in (0x51521aa,0x5152343):
    bind(site,0x64e0f70,0x15ed960)
for site in (0x5152207,0x51523a0):
    bind(site,0x64e0f78,0x162a9a0)
fixed=struct.unpack_from('<d',data,0x459718)[0]
assert fixed==60
print('0x459718',data[0x459718:0x459720].hex(),fixed)
B=10**9
mask=2**64-1

def oracle(y,n,s,f,d,mutant=''):
    rational=Fraction(d)*B
    ns=int(rational) if mutant=='truncate' else round(rational)
    if mutant=='lower_cap':
        ns=min(ns,(mask>>1)-1)
    else:
        ns=min(ns,mask>>1)
    whole=ns*0x112e0be826d694b3>>90
    sub=(ns-whole*B)&0xffffffff
    assert (whole,sub)==divmod(ns,B)
    if f>=B and mutant!='ordinary':
        if whole==0 and f+sub<2*B+(mutant=='inclusive'):
            return calendar['packed'](y,n),s,f+sub
        f-=B
    s+=whole
    f+=sub
    if f>=B:
        s+=1
        f-=B
    days=s*0x1845c8a0ce512957>>77
    spill=days*86400
    assert 0<=s-spill<86400
    assert (spill+0xffdf3b645a1cac08)&mask>=0xffbe76c8b4395811
    assert (spill+0xffff574000000000)&mask>=0xfffeae7ffffeae81
    date=shift(y,n,days)
    return (date,s-spill,f) if date else (0,0,0)

delays=[0.,-0.,0.5e-9,0.75e-9,1/1024,3/1024,0.5,1.,60.,86400.,2.**63,
        math.nextafter(2.**64,0.),(2**63-1)/B,1.9999999999]
for k in range(-32,34):
    delays.extend([2.**k,math.nextafter(2.**k,0.),math.nextafter(2.**k,math.inf)])
cases=[]
expected=bytearray()
controls=set(['truncate','lower_cap','ordinary','inclusive','fixed'])
for y,n in [(-262143,1),(-1,365),(0,366),(1900,59),(2000,366),(2100,365),(262142,365)]:
    for s in (0,59,86340,86399):
        for f in (0,1,500000000,B-1,B,B+1,1500000000,2*B-1):
            if f>=B and s%60!=59:
                continue
            args=y,n,s,f
            secondary=oracle(*args,fixed)
            for d in delays:
                primary=oracle(*args,d)
                for m in sorted(controls):
                    if (oracle(*args,59.)!=secondary if m=='fixed' else oracle(*args,d,m)!=primary):
                        print('distinguishing input',m,args,d)
                        controls.remove(m)
                cases.append(f"{calendar['packed'](y,n)&0xffffffff} {s} {f} {struct.unpack('<Q',struct.pack('<d',d))[0]}\n")
                expected.extend(struct.pack('<iIIiII',*primary,*secondary))
assert not controls
with tempfile.TemporaryDirectory() as tmp:
    lib,exe=Path(tmp)/'libhandoff.rlib',Path(tmp)/'compare'
    rust=['rustc','--edition=2024','-O']
    sp.run([*rust,'--crate-type=rlib','--crate-name=handoff','src/node115-digest-reference-handoff/lib.rs','-o',lib],check=True)
    sp.run([*rust,here/'compare.rs','--extern','handoff='+str(lib),'-o',exe],check=True)
    raw=sp.check_output([exe],input=''.join(cases).encode())
    assert raw==expected
    print(len(cases),'deadline pairs',hashlib.sha256(raw).hexdigest())
