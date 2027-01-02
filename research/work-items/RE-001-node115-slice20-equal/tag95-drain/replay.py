"""Interpret decoded operands in a bounded synthetic image. No native target execution."""
from pathlib import Path
from collections import Counter
import json, runpy, struct, subprocess as sp, sys

here = Path(__file__).resolve().parent
rec = runpy.run_path(str(here.parent/'tag95-records/replay.py'))
md, data, sha, mask = (rec[k] for k in ('md','data','sha','mask'))
start,end = 0x51dcbd0,0x51dcf7a
target = data[start-4096:end-4096]
S,O,T = 20000,20100,21000
def decode(raw):
    code = {i.address:i for i in md.disasm(raw,start)}
    if not (sum(i.size for i in code.values()) == end-start):
        raise AssertionError()
    return code

def project(code,state,out,image,seen):
    mem = bytearray(image)+bytearray(T+8-len(image))
    struct.pack_into('<9Q',mem,S,*state)
    struct.pack_into('<3Q',mem,O,*out)
    r = dict(rsp=T,rdi=O,rsi=S,rax=0,rbp=0,rbx=0,r12=0,r13=0,r14=0,r15=0)
    effects = []
    def name(a):
        k = i.reg_name(a)
        if k.startswith('e'):
            return 'r'+k[1:]
        return k.rstrip('wd')
    def addr(a):
        m = a.mem
        return (r[name(m.base)]+(r[name(m.index)]*m.scale if m.index else 0)+m.disp)&mask
    def get(a):
        if a.type==2:
            return a.imm&mask
        if a.type==1:
            return r[name(a.reg)]&((1<<(8*a.size))-1)
        p = addr(a)
        if p==0x64df4a0:
            return 0x635de30
        if not (p+a.size<=len(mem)):
            raise AssertionError()
        return int.from_bytes(mem[p:p+a.size],'little')
    def put(a,x):
        x &= (1<<(8*a.size))-1
        if a.type==1:
            r[name(a.reg)] = x
        else:
            p = addr(a)
            if not (S<=p<T):
                raise AssertionError()
            mem[p:p+a.size] = x.to_bytes(a.size,'little')
    pc = start
    status = 0
    for _ in range(5000):
        seen.add(pc)
        i = code[pc]
        op = i.mnemonic
        pc = r['rip'] = pc+i.size
        if op=='ret':
            if not (r['rsp']==T):
                raise AssertionError()
            break
        if 'nop' in op:
            continue
        a,*rest = i.operands
        if rest:
            b, = rest
        if op=='call':
            if a.type==3 and addr(a)==0x64df830:
                status = i.address
                if not (r['rdi']=={0x51dcf63:0x64a36e8,0x51dcf72:0x64a37a8}[status]):
                    raise AssertionError()
                break
            if not (get(a)==0x635de30):
                raise AssertionError()
            effects.extend([r['rdi'],r['rsi'],r['rdx']])
            for k in 'rax rcx rdx rdi rsi r8 r9 r10 r11'.split():
                r.pop(k,None)
        elif op=='push':
            r['rsp']-=8
            struct.pack_into('<Q',mem,r['rsp'],get(a))
        elif op=='pop':
            put(a,struct.unpack_from('<Q',mem,r['rsp'])[0])
            r['rsp']+=8
        elif op in ('mov','movzx','movups'):
            put(a,get(b))
        elif op=='lea':
            put(a,addr(b))
        elif op in ('xor','xorps'):
            if not (a.reg==b.reg):
                raise AssertionError()
            put(a,0)
            if op=='xor':
                z,carry=True,False
        elif op in ('test','cmp'):
            x,y=get(a),get(b)
            z,carry=(x==y,x<y) if op=='cmp' else (not (x&y),False)
        elif op in ('and','add','sub','inc','dec'):
            x,y=get(a),get(b) if rest else 1
            v={'and':x&y,'add':x+y,'sub':x-y,'inc':x+1,'dec':x-1}[op]
            put(a,v)
            z=get(a)==0
        elif op=='cmove':
            if z:
                put(a,get(b))
        elif op.startswith('j'):
            if {'jmp':True,'je':z,'jne':not z,'jb':carry,'jae':not carry}[op]:
                pc=get(a)
        else:
            raise AssertionError(op)
    else:
        raise AssertionError('step limit')
    return [status,*struct.unpack_from('<9Q',mem,S),*struct.unpack_from('<3Q',mem,O),*effects]

def cases():
    for h in (0,1,2,7,8,9,16):
        image = bytearray(16384)
        for j in range(18):
            n = 512*(j+1)
            struct.pack_into('<Q',image,n,n-512)
            struct.pack_into('<HHQQQ',image,n+316,0,2,n+512,n+512,n+512)
        for kind in (0,1,2,1+2**32):
            for count in (0,1,mask):
                for node,l,index in [(0,512,h),(512,h,1),(512,h,2),(1024,h,3),(1536,h,mask)]:
                    yield [kind,node,l,index,7,8,9,10,count],[31,32,33],image
    for depth in range(1,12):
        image=bytearray(16384)
        for j in range(depth):
            struct.pack_into('<Q',image,512*(j+2),512*(j+1))
            struct.pack_into('<Q',image,512*(j+1)+320,512*(j+2))
        for count in (0,1):
            yield [1,0,512,depth,1,0,512,depth,count],[11,12,13],image

if __name__=='__main__':
    temp = Path(sys.argv[1])
    code=decode(target)
    for pc,i in code.items():
        print(f'{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())
    rows=list(cases())
    blob=b''.join(struct.pack('<12Q',*a,*b)+c for a,b,c in rows)
    actual=sp.check_output([temp/'fixtures'],input=blob)
    print('fixtures',sha(blob),'results',sha(actual))
    seen=set()
    expected=[project(code,*row,seen) for row in rows]
    got=[list(map(int,line.split())) for line in actual.splitlines()]
    if not (len(got)==len(rows)):
        raise AssertionError()
    for j,(x,y) in enumerate(zip(expected,got)):
        if not (x==y):
            raise AssertionError((j,x,y))
    print('PASS',len(rows),Counter(hex(x[0]) for x in got),'visited',len(seen),'of',len(code),'missing',*[hex(x) for x in code if x not in seen])
    for site in (0x51dccca,0x51dccea,0x51dcdeb,0x51dcf4b,0x51dce79,0x51dce89,0x51dcbf2):
        raw=bytearray(target)
        pos=site-start+code[site].size-1
        raw[pos]^=1
        alt=decode(raw)
        j=next(j for j,row in enumerate(rows) if project(alt,*row,set())!=got[j])
        print('detected',hex(start+pos),'case',j)
    obj=(temp/'body').read_bytes()
    print(json.dumps(dict(label='tag95_drain::step',va=hex(start),file_offset=hex(start-4096),
        target_sha256=sha(data),source_sha256=sha(Path('src/node115-slice20-equal/tag95_drain.rs').read_bytes()),
        target_size=len(target),target_body_sha256=sha(target),compiler_size=len(obj),compiler_sha256=sha(obj),
        raw_equal=obj==target,masks=[],cases=len(rows),visited=len(seen),instructions=len(code))))
    print('compiler hex',obj.hex())
