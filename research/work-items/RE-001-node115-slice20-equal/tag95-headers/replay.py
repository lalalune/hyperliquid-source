"""Static operand replay of the #115 header builder and full Rust probe."""
from pathlib import Path
import hashlib
import runpy
import struct
import subprocess as sp
import sys
from collections import Counter

folder = Path(__file__).resolve().parent
p = runpy.run_path(str(folder.parent/'optional-tail/predicates.py'))
md, check, data = p['md'], p['require'], p['data']
node = p['base']['NODE']
print(p['base']['SHA'], p['cs'].__version__, flush=True)
frames = sp.check_output(['readelf','-wf',node],text=True)
for pair in ['5378220..000000000537aa59','4e079e0..0000000004e07b6f','4e55ff0..0000000004e56693']:
    line, = [s for s in frames.splitlines() if 'pc=000000000'+pair in s]
    print(line, flush=True)
start,end = 0x4e079e0,0x4e07b6f
site = 0x5379d4e
call = next(md.disasm(bytes(data[site-4096:site-4096+5]),site))
check(call.mnemonic=='call' and call.operands[0].imm==start)
print(hex(site),call.bytes.hex(),call.mnemonic,call.op_str, flush=True)
obj = Path(sys.argv[1])
raw = obj.with_suffix('.raw')
sp.run(['objcopy','--dump-section',f'.text.headers={raw}',obj],check=True)
source = raw.read_bytes()
raw.unlink()
rel = sp.check_output(['readelf','-Wr',obj],text=True)
line, = [s for s in rel.splitlines() if ' compare - 4' in s]
check('R_X86_64_GOTPCREL' in line and int(line.split()[0],16)==0x1b0)
print(line, flush=True)
target = bytes(data[start-4096:end-4096])
mask = 2**64-1
aliases = dict(esi='rsi',ecx='rcx',r11b='r11',r9b='r9',eax='rax',edi='rdi',edx='rdx',dil='rdi',ebx='rbx',
               r10b='r10',r8b='r8',r8d='r8',r9d='r9',r10d='r10',r11d='r11')

def decode(blob,base,show=False):
    code = {}
    for i in md.disasm(blob,base):
        if show:
            print(f'{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip(), flush=True)
        args = []
        for x in i.operands:
            if x.type == 1:
                name = i.reg_name(x.reg)
                args.append(aliases.get(name,name))
            elif x.type == 2:
                args.append(x.imm & mask)
            else:
                if x.mem.index:
                    check(i.mnemonic=='lea' and x.mem.scale==1 and not x.mem.disp)
                    args.append((i.reg_name(x.mem.base),i.reg_name(x.mem.index)))
                    continue
                check(not x.mem.index and x.size==8)
                args.append((i.reg_name(x.mem.base),x.mem.disp))
        code[i.address] = (i.mnemonic,args,i.address+i.size)
    check(i.address+i.size == base+len(blob))
    return code

def evaluate(code,pc,inputs,reply,seen,entry=123):
    reg = {'rdi':0,'rsi':32,'rsp':4096,'rbx':123}
    reg['r11' if pc==start else 'rdx'] = entry
    mem = dict(enumerate(inputs))
    output = ()
    def get(x):
        if isinstance(x,int):
            return x
        if isinstance(x,str):
            return reg[x]
        loc = reg[x[0]]+x[1]
        check(loc%8==0)
        return mem[loc//8]
    for _ in range(140):
        seen.add(pc)
        m,args,pc = code[pc]
        if m == 'ret':
            check(reg['rsp']==4096 and reg['rbx']==123)
            return output,reg['rax'] & 255
        a = args[0]
        if len(args)==2:
            b = args[1]
        if m in ('mov','movabs'):
            if isinstance(a,tuple):
                check(a[0]=='rsp' and a[1]%8==0)
                mem[(reg['rsp']+a[1])//8] = get(b)
            else:
                reg[a] = get(b)
        elif m=='lea':
            reg[a] = (reg[b[0]]+get(b[1]))&mask
        elif m=='push':
            reg['rsp'] -= 8
            mem[reg['rsp']//8] = get(a)
        elif m=='pop':
            reg[a] = mem[reg['rsp']//8]
            reg['rsp'] += 8
        elif m=='xor':
            check(a==b)
            reg[a] = 0
            x,y = 0,0
        elif m=='neg':
            overflow = get(a)==1<<63
            reg[a] = -get(a)&mask
        elif m=='test':
            x,y = get(a)&get(b),0
        elif m in ('cmp','sub'):
            x,y = get(a),get(b)
            if m=='sub':
                reg[a] = (x-y)&mask
        elif m=='add':
            reg[a] = (get(a)+get(b))&mask
        elif m=='shl':
            reg[a] = (get(a)<<get(b))&mask
        elif m=='setne':
            check(get(a)==0)
            reg[a] = int(x!=y)
        elif m.startswith('cmov'):
            if {'cmovae':x>=y,'cmove':x==y,'cmovb':x<y,'cmovbe':x<=y}[m]:
                reg[a] = get(b)
        elif m=='call':
            check((pc,a) in [(0x4e07b66,0x4e55ff0),(0x1b4,('rip',0))])
            check(not output and reg['rsi']==reg['rdi']+72)
            output = tuple(get((side,i)) for side in ['rdi','rsi'] for i in range(0,72,8))
            reg['rax'] = reply
        elif m=='jno':
            if not overflow:
                pc = a
        elif {'ja':x>y,'je':x==y,'jne':x!=y,'jmp':True}[m]:
            pc = a
    raise ValueError('no return')

t,s = decode(target,start,True),decode(source,0)
print('lengths target/source',len(target),len(source),'equal bytes at same offset',
      sum(a==b for a,b in zip(target,source)),'full equal',target==source, flush=True)
for blob in (target,source):
    print(hashlib.sha256(blob).hexdigest(), flush=True)
seen,compiled = set(),set()
rows = bytearray()
high = 1<<63
counts = Counter()
cases = []
for n in [0,1,2,5,7,8,9,high,mask]:
    headers = [(cap,base,head,n) for cap in [0,1,7,high,high+3,mask]
               for base in [0,17,mask-8] for head in [0,1,5,7,8,16,mask]]
    for j,h in enumerate(headers):
        for rhs in [h, headers[(j*17+11)%len(headers)], (*h[:3],n^1)]:
            cases.append(h+rhs)
for inputs in cases:
    for entry,reply in [(0,0),(123,1),(mask,1)]:
        out,result = evaluate(t,start,inputs,reply,seen,entry)
        actual = evaluate(s,0,inputs,reply,compiled,entry)
        if (out,result) != actual:
            raise ValueError(inputs,entry,out,actual)
        counts[(out[0],out[9]) if out else 'early'] += 1
        rows.extend(struct.pack('<26Q3BQ',*inputs,*(out or (0,)*18),reply,result,bool(out),entry))
for code,visited in [(t,seen),(s,compiled)]:
    print('visited',len(visited),'of',len(code), flush=True)
    check(code.keys()==visited)
print(counts, flush=True)
p['check'](folder,'tag95_headers',rows)
for va,bit in [(0x4e079e8,1),(0x4e07a40,1),(0x4e07a68,1),(0x4e07b0a,1),
               (0x4e07b55,8),(0x4e07b62,1)]:
    bad = bytearray(target)
    bad[va-start] ^= bit
    mutated = decode(bytes(bad),start)
    for inputs in cases:
        try:
            if evaluate(mutated,start,inputs,1,set())==evaluate(t,start,inputs,1,set()):
                continue
        except (ValueError,KeyError):
            pass
        print('detected',hex(va),'xor',bit,inputs, flush=True)
        break
    else:
        raise ValueError(hex(va))
