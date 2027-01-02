"""Static differential through normal return of the weight update."""
from pathlib import Path
import runpy
from itertools import product
from collections import Counter
from struct import pack, unpack

here = Path(__file__).resolve().parent
shared = runpy.run_path(str(here.parents[1]/'vaults-amount-helper-115/shared-memory/replay.py'))
v, c, image, hi, builds = (shared[k] for k in ('v','c','image','hi','builds'))
builds.__globals__['here'] = here
entry = 0x44ad9e0
owner = v.HEAP_BASE + 0xd000
child, key, seed, rows, temp = (owner+i*0x400 for i in range(1,6))
helpers = {0x45525a0, 0x45578e0, 0x4546c80, 0x454e1d0, 0x4571a10, 0x4571f10,
           0x4563a70, 0x3bcc440, 0x3dda220, 0x3d99730, 0x3cd3dd0, 0x3f170d0,
           0x3cd3550, 0x3f19c20, 0x455e070}
for addr in sorted(helpers|{entry}):
    print('FDE', *map(hex,image.exact_fde(addr)))


class Update(shared['Shared']):
    def one(self, initial, delta, bits, target, fault):
        self.fresh(self.setup(0,702,0,fault,1))
        m = self.machine
        m.real |= helpers|{v.FEE}
        mem = m.memory
        mem.put_bytes(owner+0x8c,bytes([3])*20)
        for i,x in enumerate((2,child,0,1)):
            mem.write(owner+i*8,8,x)
        mem.write(child,8,0)
        mem.write(child+0xe6,2,1)
        mem.put_bytes(child+8,bytes([1])*20)
        mem.put_bytes(key, bytes([target])*20)
        mem.put_bytes(seed,bytes(range(12)))
        for i,x in enumerate((4,rows,3,1)):
            mem.write(owner+0x50+8*i,8,x)
        mem.put_bytes(rows+216,bytes([4])*20+bytes(4)+pack('<Q',bits)+bytes(range(40)))
        for slot,hook in [(0x64e67d0,self.grow), (0x64df588,self.resize),
                          (0x64df568,self.copy), (0x64df480,self.alloc),
                          (0x64df4a0,self.free), (0x64dfb50,self.compare)]:
            mem.statics[slot]=slot
            m.slots[slot]=hook
        for slot, dest in [(0x64eabf8,0x455e070)]:
            if not (shared["total"]["base"]["rel"][slot][:2]==(8,dest)):
                raise AssertionError()
            mem.statics[slot]=dest
            m.real |= {dest}
        self.live = False
        try:
            m.run(entry,{v.RDI:owner,v.RSI:key,v.RDX:delta,v.RCX:initial,v.R8:seed,v.R9:v.CTX})
            end='ok'
        except v.Panicked as e:
            end=str(e)
        except v.Halt as e:
            if not str(e).startswith('division by zero at'):
                raise
            end='divide'
        if not (not self.live):
            raise AssertionError()
        cap,base,head,n=(mem.read(owner+0x50+i*8,8) for i in range(4))
        if not (cap==4 and base==rows and 1<=n<=2):
            raise AssertionError()
        result=[]
        for i in range(n):
            p=base+72*((head+i)%cap)
            k=mem.bytes_at(p,20)
            if not (k==bytes([k[0]])*20):
                raise AssertionError()
            result.append(f'{k[0]}='+mem.bytes_at(p+24,48).hex())
        return end+' '+' '.join(sorted(result))

    def grow(self,m):
        p=m.regs[v.RDI]
        if not (self.live and m.memory.read(p,8)==1 and m.memory.read(p+8,8)==temp):
            raise AssertionError()
        m.memory.write(p,8,4)

    def resize(self,m):
        if not (self.live and m.regs[v.RDI]==temp and m.regs[v.RSI]<=1024):
            raise AssertionError()
        m.regs[v.RAX]=temp

    def copy(self,m):
        m.memory.copy(m.regs[v.RDI],m.regs[v.RSI],m.regs[v.RDX])
        m.regs[v.RAX]=m.regs[v.RDI]

    def alloc(self,m):
        if not (not self.live and 64<=m.regs[v.RDI]<=1024):
            raise AssertionError(m.regs)
        self.live=True
        m.regs[v.RAX]=temp

    def free(self,m):
        if not (self.live and m.regs[v.RDI]==temp):
            raise AssertionError()
        self.live=False

    def compare(self,m):
        if not (m.regs[v.RDX]==20):
            raise AssertionError()
        a,b=(m.memory.bytes_at(m.regs[r],20) for r in (v.RDI,v.RSI))
        m.regs[v.RAX]=((a>b)-(a<b))&0xffffffff


if __name__=='__main__':
    u=Update(image)
    samples = [0, 0x7fefffffffffffff, 0x7ff8000000000010, 0x7ff0000000000000,
               *[unpack('<Q',pack('<d',x))[0] for x in (-0.5,0.25,1e-7,1.0)]]
    samples += [samples[-2]-1,samples[-2]+1]
    cases = list(product([(1000000,0),(1000000,1),(1,-1),(hi,1),(1000000,-999999),
                          (hi+1,-1),(2000000,-500000)],samples,[2,4,5],range(4)))
    inputs,expected=[],[]
    counts=Counter()
    seen=set()
    for (initial,delta),bits,k,fault in cases:
        args = initial,delta%(1<<64),bits,k,fault
        out=u.one(*args)
        inputs.append(f'0 702 0 {fault} 1 {initial} {args[1]} {bits} {k}\n')
        expected.append(out)
        counts[k,out.split()[0]]+=1
        seen.update(u.machine.seen)
    print(counts)
    print('visited',*[hex(x) for x in sorted(helpers|{entry,0x44ae2a4}) if x in seen])
    for i in (0,4,8,121,122,123):
        print(inputs[i].strip(),expected[i])
    builds(inputs,expected)
    for pc,old,new in [(0x44ae009,0x77,0x73),(0x44ae085,8,4)]:
        if not (image.blob[image.offset(pc)]==old):
            raise AssertionError()
        bad=Update(image,{pc:new})
        changes=sum(bad.one(initial,delta%(1<<64),bits,k,fault)!=out
                    for ((initial,delta),bits,k,fault),out in zip(cases,expected,strict=True))
        print(hex(pc),old,new,changes,'changed')
        if not (changes):
            raise AssertionError()
