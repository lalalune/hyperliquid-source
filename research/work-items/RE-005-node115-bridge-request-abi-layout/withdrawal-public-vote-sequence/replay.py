"""Static bridge path through compact recovery, with public fixture scalars."""
from pathlib import Path
import struct
import sys
import hashlib
import subprocess

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parents[1]/"RE-010-node115-action-public-recovery"))
import traces as t
from traces import ACT, OUT, RDI, RSI, RDX, RCX
image = t.model.load_image(expected=t.TARGET)
print('RE-005 #3917 Linux x86-64 #115',t.TARGET)
oracle = t.signing.Oracle(image)
rig = oracle.rig
def read(va,n):
    off=image.offset(va)
    return image.blob[off:off+n]
class Reached(Exception):
    pass

def bridge(x,mode,name,address):
    def run(m,mem):
        def registry(cpu):
            a=cpu.regs
            assert a[RCX]==5-mode
            assert struct.pack('<QQ',a[RSI],a[RDX])==name.ljust(16,b'\0')
            mem.put_bytes(a[RDI],b'\1'+address)
        def capture(cpu):
            a=cpu.regs
            assert mem.bytes_at(a[RSI],72)==x[16:88]
            raise Reached(mem.bytes_at(a[RDX],32))
        for slot,hook in [(0x64e1060,registry),(0x64e0ad8,capture)]:
            m.slots[rig.rel[slot]]=hook
        mem.put_bytes(ACT,x)
        try:
            m.run(0x44d7210,{RDI:OUT,RSI:ACT+256,RDX:mode,RCX:ACT+512,8:ACT,9:ACT+768})
        except Reached as e:
            return e.args[0],rig.updates.copy()
        raise AssertionError('recovery not reached')
    return oracle.evaluate(run)

from collections import Counter

def sha(b):
    return hashlib.sha256(b).hexdigest()

for va in (0x44d7210,0x4526e40,0x4526230,0x46e1cb0,0x169e950,0x1536a90,0x368acd0):
    a,b=image.exact_fde(va)
    print('FDE',hex(a),hex(b),sha(read(a,b-a)))
for pc in (0x44d72ed,0x4526e5a,0x4526eec,0x44d73c1):
    ins=read(pc,6)
    assert ins[:2]==b'\xff\x15'
    slot=pc+6+int.from_bytes(ins[2:],'little',signed=True)
    print('call',hex(pc),ins.hex(),hex(slot),hex(rig.rel[slot]))
for a,b in [(0x44d73c7,0x44d73dc),(0x44d7480,0x44d748c),(0x368b41f,0x368b43c),
            (0x368b469,0x368b49c),(0x44d7765,0x44d7773),(0x422e24d,0x422e265)]:
    print(hex(a),read(a,b-a).hex())

other=t.model.Rig(image)
stdin=bytearray()
want=bytearray()
counts=Counter()
vectors=['mode\tamount\tnonce\tdigest\taddress0\taddress1']
for mode,va in [(2,0x466f0d),(3,0x466ed5)]:
    name=read(va,14)
    contract=bytes.fromhex(read(va+14,42)[2:].decode())
    print(hex(va),name,contract.hex())
    for amount,nonce in [(0,0),(1,2**64-1),(0xccccccccccccccb,2**63)]:
        base=struct.pack('<QQ',amount,nonce)+bytes(72)+bytes(range(40))
        digest,updates=bridge(base,mode,name,contract)
        assert len(updates)==10
        print('hash lengths',list(map(len,updates)),sha(b''.join(updates)))
        def recover(r,s,v,d):
            result,events=t.trace(other,(r,s,v,d),False)
            counts[events]+=1
            return result,other.updates.copy()
        addresses=[recover(t.R,t.S,i,digest)[0] for i in (0,1)]
        vectors.append('\t'.join(map(str,[mode,amount,nonce,digest.hex(),*addresses])))
        votes={}
        selected=False
        for step,(v,who,r) in enumerate([(0,0,t.R),(27,0,t.R),(1,0,t.R),(2,1,t.R),
                (1,1,t.N),(28,1,0),(36,1,t.R),(35,0,t.R),(255,0,t.R),(28,1,t.R)]):
            x=bytearray(base)
            x[16:88]=t.native(r,t.S,v,digest)+bytes([step])*7
            if step==8:
                x[88]^=1
            d,blocks=bridge(x,mode,name,contract)
            result,point=recover(r,t.S,v,d)
            stdin.extend(bytes([mode])+name.ljust(16,b'\0')+contract+bytes.fromhex(''.join(addresses))+bytes([step,who,0])+x)
            for block in blocks+point:
                want.extend(struct.pack('<H',len(block))+block)
            reply=bytearray([165]*112)
            status=0
            if len(result)<3:
                reply[:2]=read(0x44d73d3+3,2)
                reply[8:16]=struct.pack('<Q',0xd500+int(result))
            elif result!=addresses[who]:
                reply[:2]=read(0x44d7482+3,2)
            else:
                reply[:2]=read(0x44d776e+3,2)
                votes[who]=x[16:88]
                # Weights two and one. The first signer reaches equality only.
                crossing=not selected and len(votes)==2
                status=2 if crossing else 1
                selected|=crossing
            counts[status,reply[:2].hex()]+=1
            want.extend(bytes([status,selected,len(votes)])+reply)
            for i in sorted(votes):
                want.extend(bytes([i])*32+votes[i])
print('calls and outcomes',counts)
print('interpreted additional callees',*[hex(v) for v in sorted(rig.real_extra)])
frozen=here/'vectors.tsv'
content='\n'.join(vectors)+'\n'
assert frozen.read_text(encoding="utf-8")==content
print('vectors',sha(content.encode()),'input',sha(stdin),'expected',sha(want))
for exe in sys.argv[1:]:
    if exe.startswith('--'):
        continue
    got=subprocess.check_output([exe],input=stdin)
    print(Path(exe).name,len(stdin)//208,len(got),sha(got))
    if got!=want:
        i=next((i for i,(a,b) in enumerate(zip(got,want)) if a!=b),min(len(got),len(want)))
        print('first difference',i,'got',got[i:i+16].hex(),'expected',want[i:i+16].hex())
    assert (got!=want)==(Path(exe).name=='before')
