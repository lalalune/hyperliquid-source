"""Static caller replay using live epoch and pair references, ring fixtures."""
import contextlib,io,runpy,sys
from pathlib import Path
from struct import pack,pack_into
from tempfile import TemporaryDirectory
from subprocess import check_output
sys.dont_write_bytecode=True
here=Path(__file__).resolve().parent
with contextlib.redirect_stdout(io.StringIO()) as log:
    prior=runpy.run_path(str(here.parent/'i3928-profile-membership/check.py'))
lines=log.getvalue().splitlines()
if not (lines[5:]==(here.parent/'i3928-profile-membership/offline.log').read_text().splitlines()[5:]):
    raise AssertionError()
print(*lines[:5],lines[-1],sep='\n')
from check import base,entry,pair,x,image,dump,sha256,source
for f in [source.parent/'profiles/vote'/p for p in ['store.rs','store/submit.rs','store/acquire.rs']]+[here/'probe.rs']:
    print(f.name,sha256(f.read_bytes()).hexdigest())
dump(0x3cdf6b0,0x3cdfa94)
dump(0x368c0b9,0x368c19e,False)
dump(0x368c01e,0x368c04d,False)
def fixture(state,head,q,k,outer,flag):
    data=bytearray(prior['build'](outer,5,k,q))
    data[0]=int(state in (0,2,4))
    data[74]=flag
    def put(off,*args):
        pack_into('<'+'Q'*len(args),data,107+off,*args)
    put(24,2,entry-8,0,int(state!=0))
    put(504,91,1,pair,0,int(state>=3),data[0])
    put(768,4,base+3200,head,3,0,1,0,0)
    for i,n in enumerate([40,100,160]):
        off=107+3200+32*((head+i)%4)
        data[off:off+32]=prior['key'](n)
    return data

class Flow(prior['Member']):
    def select(self,pc):
        m,r=self.memory,self.regs
        a,b,c=r[x.RDI],r[x.RSI],r[x.RDX]
        if pc==0x368b9d0:
            m.put_bytes(base+24,self.arena[24:56])
            m.put_bytes(entry-8,self.arena[504:552])
            m.put_bytes(pair,self.arena[768:832])
            self.real.update([0x45596d0,0x4352850,0x3ccef30,0x3f14910,0x3ccf380,0x3f17f20,0x3cdf6b0,0x4552770])
        if pc==0x368c01e and any(self.arena[56:64]):
            # Inject the earlier pending-count result for the large history.
            r[x.RAX]=int.from_bytes(self.arena[56:64],'little')
            return pc+5
        if pc==0x368bca7:
            return pc
        if pc==0x3f149eb:
            if not ((a,b)==(base+24,0)):
                raise AssertionError()
            m.put_bytes(entry-8,m.bytes_at(c,48))
            m.write(a+24,8,1)
            return pc+5
        if pc==0x3f18022:
            if not ((a,b)==(entry,0)):
                raise AssertionError()
            m.put_bytes(pair,m.bytes_at(c,64))
            m.put_bytes(entry,pack('<4Q',1,pair,0,1))
            return pc+5
        if pc==0x368c0b9:
            if not ((r[x.RBP],r[x.R13])==(entry,pair)):
                raise AssertionError()
        if pc in (0x368c0fe,0x368c187):
            if not (a==pair):
                raise AssertionError()
            key=m.bytes_at(b,32)
            end=pc+5
            pc=self.advance(pc)
            for _ in range(1000):
                if pc==end:
                    # Reuse Vote's trace-only hook after interpreting insert.
                    r[x.RDI],r[x.RSI]=a,b
                    if not (m.bytes_at(b,32)==key):
                        raise AssertionError()
                    return end-5
                if pc==0x3cdfa28:
                    if not (r[x.RDI]==pair and m.bytes_at(r[x.RDX],32)==key):
                        raise AssertionError()
                    rows=self.keys()
                    idx=r[x.RSI]
                    if not (idx<=len(rows)):
                        raise AssertionError()
                    rows.insert(idx,key)
                    m.put_bytes(pair,pack('<4Q',4,base+3200,0,len(rows)))
                    m.put_bytes(base+3200,b''.join(rows))
                    pc+=5
                else:
                    pc=self.advance(pc)
            raise AssertionError('insert bound')
        return super().select(pc)

    def advance(self,pc):
        if pc in (0x45527b2,0x455284f,0x4552876,0x45528df,0x455290a):
            row=x.decode(self.read_code,pc)
            if not (row.op=='calli' and self.get(row.a,8)==0x64dfb50 and self.regs[x.RDX]==32):
                raise AssertionError()
            a,b=[self.memory.bytes_at(self.regs[i],32) for i in (x.RDI,x.RSI)]
            self.regs[x.RAX]=next((u-v for u,v in zip(a,b) if u!=v),0)&0xffffffff
            return row.next
        return super().advance(pc)

    def keys(self):
        m=self.memory
        cap,addr,h,n=[m.read(pair+i,8) for i in range(0,32,8)]
        return [m.bytes_at(addr+32*((h+j)%cap),32) for j in range(n)]

    def compare(self,data):
        trace=super().compare(data)
        m=self.memory
        n=m.read(base+48,8)
        suffix='/'+''.join(f'{k[-1]:02x}' for k in self.keys()) if n and m.read(entry+24,8) else ''
        return trace+f':{n}'+suffix

def probe(cases):
    with TemporaryDirectory() as tmp:
        args=[]
        for name,path,ed in [('node115_validator_epoch_ring',prior['epoch'],'2024'),
                             ('node115_staking_projection',source,'2021')]:
            lib=tmp+'/lib'+name+'.rlib'
            check_output(['rustc','-O','--edition='+ed,'--crate-name='+name,'--crate-type=rlib',path,'-o',lib])
            args+=['--extern',name+'='+lib]
        check_output(['rustc','-O','--edition=2024',here/'probe.rs',*args,'-o',tmp+'/probe'])
        return check_output([tmp+'/probe'],input=b''.join(cases)).decode().splitlines()

cases=[fixture(s,h,q,k,o,f) for s in range(5) for h in (range(4) if s>=3 else [0])
       for q in range(4) for k in (10,70,100,130,190,101) for o,f in [(0,1),(1,1),(2,1),(0,0)]]
for n in [2199,2200,2201]:
    for state in range(5):
        case=fixture(state,0,2,70,0,1)
        pack_into('<Q',case,107+56,n)
        cases.append(case)
machine=Flow(image)
actual=probe(cases)
for i,(case,result) in enumerate(zip(cases,actual,strict=True)):
    expected=machine.compare(case)
    if not (result==expected):
        raise AssertionError((i,result,expected))
    print(i,result)
print('matched',len(actual))
for addr,new,i in [(0x3cdf940,0,3*96+8),(0x368c124,1,48),(0x368c025,0x96,1056),
                   (0x3f14941,0,48)]:
    try:
        changed=Flow(image,{addr:new}).compare(cases[i])
    except AssertionError as exc:
        if not (addr==0x368c124 and str(exc)=="pending during clone"):
            raise AssertionError()
        changed=str(exc)
    if not (changed!=actual[i]):
        raise AssertionError((hex(addr),i))
    print('detected',hex(addr),new,i,changed)
print('accepted',sum('/1:' in t for t in actual),'insert calls',sum('I' in t for t in actual))
