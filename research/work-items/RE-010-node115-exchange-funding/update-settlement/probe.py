"""Specialize the parent synthetic heap for mixed position stores."""
import inspect
import sys
from collections import Counter
from hashlib import sha256
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import settlement as s
import verify as v

img = v.elf.load_image(expected=v.TARGET)
print('node115', v.TARGET)
for start in [0x36fa8f0,0x45729b0,0x3e8fbf0,0x3cd9410,0x388e7c0,0x3dcb850,0x3577680,0x35255d0,0x3708e80,0x34f7150,0x4546900,0x3914040, 0x4205370, 0x45050e0, 0x44770f0, 0x4203d00, 0x3cd25c0, 0x455cb20, 0x3db0ea0, 0x390eca0, 0x4206f70]:
    a, b = img.exact_fde(start)
    print('FDE', hex(a), hex(b), sha256(img.blob[img.offset(a):img.offset(a)+b-a]).hexdigest())


def cases():
    for i in range(36):
        n = (65,64,64)[i%3]
        key = (0,1,3,0,n-1,2)[i//3%6]
        rows = [(k,(i+k)%2,100+k,10 if k==key else -1,-3,4,5) for k in range(n)]
        yield [s.double(0.5)]*4,[20]*4,[s.MIN]*4,[(100,rows)]


def locate(mem, base):
    def walk(ptr, depth):
        count = mem.read(ptr+0x322,2)
        assert count <= 11
        for i in range(count+1):
            if depth:
                yield from walk(mem.read(ptr+0x328+i*8,8),depth-1)
            if i < count:
                yield mem.read(ptr+0x2c8+8*i,8), ptr+64*i
    cap,ptr,head,n = (mem.read(base+j*8,8) for j in range(4))
    if cap == 1<<63:
        yield from walk(ptr,head)
    else:
        for j in range(n):
            at = ptr+72*((head+j)%cap)
            yield mem.read(at,8),at+8


source = inspect.getsource(s.interpret)
def replace(old, new):
    global source
    assert source.count(old) == 1
    source = source.replace(old, new)


replace('if row.va == 0x3cd25c0:', 'if row.va == 0x3cd25c0 and phase!="setup":')
replace('return pos_base(i)+72*((ordinal+i+j)%5)', 'return slots[j]-8')
replace('entries=cpu.real', '''cpu.real.update({0x36fa8f0,0x45729b0,0x3e8fbf0,0x3cd9410,0x388e7c0,0x3dcb850,0x3577680,0x35255d0,0x3708e80,0x34f7150,0x4546900,0x45729b0})
    entries=cpu.real''')
replace('if c.at in (0x36eff8e', '''if phase=="setup":
            assert c.regs[x.RDI] in (72*63,72*64,808,904)
            c.regs[x.RAX]=BASE+0x40000+len(allocated)*0x1400
            allocated.append(c.regs[x.RDI])
        elif c.at in (0x36eff8e''')
replace('put(current,5,pos_base(i),(ordinal+i)%5,len(positions),sum(p[3]!=0 for p in positions))','''phase="setup"
            n=len(positions)
            key=(0,1,3,0,n-1,2)[ordinal//3%6]
            hit=ordinal%3==2
            head=(ordinal*17)%67
            put(current,67,pos_base(i),head,n-1+int(hit),n)
            allocated=[]
            slots=[]
            incoming=BASE+0x38000
            old=BASE+0x38100''')
replace('put(pos_entry(i,j),asset,(leverage<<32)|mode,isolated,size,*acc)', '''if asset==key:
                    put(incoming,(leverage<<32)|mode,isolated,size,*acc)
                at=pos_base(i)+72*((head+j-int(j>key and not hit))%67)
                if asset!=key:
                    put(at,asset,(leverage<<32)|mode,isolated,size,*acc)
                elif hit:
                    put(at,asset,(leverage<<32)|(1-mode),77,-9,8,7,6)''')
replace('        accounts()', '''        assert cpu.run(0x3cd9410,{x.RDI:old,x.RSI:current,x.RDX:key,x.RCX:incoming})==old
        pairs=list(locate(mem,current))
        assert [k for k,_ in pairs]==list(range(n))
        slots=[v for k,v in pairs]
        previous=[mem.read(old,1),*(signed(old+j*8) for j in range(1,6))] if mem.read(old,4)!=2 else [2]
        tree=int(mem.read(current,8)==1<<63)
        accounts()''')
replace('yield fields(args),fields(values)', 'yield fields(args),fields(values+[tree]+previous)')
replace('phase!="setup" and row.va in entries','row.va in entries')
replace("cpu.calls={", """mem.statics[0x64e93a0]=img.relative()[0x64e93a0]
    cpu.real.add(mem.statics[0x64e93a0])
    cpu.calls={""")
print("sort",hex(img.relative()[0x64e93a0]))
scope=dict(vars(s),examples=cases,locate=locate)
exec(source,scope)
interpret=scope['interpret']
coverage=Counter()
ref=list(interpret(img,coverage=coverage))
print("entry counts",[(hex(k),v) for k,v in sorted(coverage.items())])
for i,(inputs,out) in enumerate(ref):
    print('input',i,inputs)
    print('target',out)
for at,old,new in [(0x3cd2730,63,64),(0x3cd2730,63,62),(0x3cd957b,2,1),(0x4203e96,1,2)]:
    assert img.blob[img.offset(at)]==old
    i=next(i for i,row in enumerate(interpret(img,{at:new})) if row!=ref[i])
    print('detected',hex(at),old,new,i)
