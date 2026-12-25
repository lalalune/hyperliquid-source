"""Static evaluation of six cancellation slices. Never load the ELF as code."""
import csv, hashlib, struct, subprocess
from pathlib import Path
from io import BytesIO
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_REG, CS_OP_MEM
from elftools.elf.elffile import ELFFile

root = Path(__file__).parent
blob = Path('artifacts/node/115/hl-node').read_bytes()
sha = hashlib.sha256(blob).hexdigest()
assert sha == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('RE-010 #3919 Linux x86-64', sha)
elf = ELFFile(BytesIO(blob))
sec = elf.get_section_by_name('.text')
base, data = sec['sh_addr'], sec.data()
assert [(k,v) for a,k,v in struct.iter_unpack('<QQq',elf.get_section_by_name('.rela.dyn').data())
        if a == 0x64e7b48] == [(8,0x42051d0)]
with open('work/index/node-115-fde.tsv') as f:
    ends = {int(r['start_va'],16):int(r['end_va'],16) for r in csv.DictReader(f,delimiter='\t')}
md = Cs(CS_ARCH_X86,CS_MODE_64)
md.detail = True

def body(a):
    return {i.address:i for i in md.disasm(data[a-base:ends[a]-base],a)}

def target(i):
    assert i.mnemonic == 'call'
    return i.operands[0].imm

# Trading, incoming calls, single and loop starts, cancel, event consumer, unlink
families = [
 (0x5570660,(0x523d8a1,0x54d3f7a),0x55708d3,0x5570bec,0x58f49a0,0x593b2f0,0x58e36c0),
 (0x5571e70,(0x523e901,0x54d9c3a),0x55720f7,0x5572421,0x58f43e0,0x593a7a0,0x58e2a80),
 (0x2c300a0,(0x262ae09,0x2bf7276),0x2c30327,0x2c30651,0x23e33b0,0x2419810,0x23ce3e0)]
M = 2**64-1
S,X,U,D,B,V = [i<<36 for i in range(1,7)]
key = bytes(range(1,21))

def evaluate(row):
    loop, val, idx, tag, tail, nd, nb, length = row
    regs = {'rsp':S,'rbx':idx}
    mem = {}
    def put(p,v,n=8):
        for j in range(n):
            mem[p+j] = (v >> (8*j)) & 255
    def get(p,n=8):
        return int.from_bytes(bytes(mem[p+j] for j in range(n)),'little')
    def vec(p):
        return tuple(get(p+j) for j in (0,8,16))
    put(U,int.from_bytes(key,'little'),20)
    put(S+0x4e0,val)
    put(S+0x40,0xdeadbeef)
    put(S+(0x38 if wide else 0x50),val)
    put(S+(0x28 if wide else 0x30),X)
    put(S+(0x18 if wide else 0x28),U)
    ptr = X+(0x4638 if wide else 0x3ac8)
    put(ptr,D)
    put(ptr+8,nd)
    for d in range(nd):
        put(D+d*512+8,B+d*0x1000000)
        put(D+d*512+16,nb)
    def reg(r):
        name = md.reg_name(r)
        return 'r'+name[1:] if name.startswith('e') else name.removesuffix('d')
    def addr(o):
        m = o.mem
        return m.disp + (regs[reg(m.base)] if m.base else 0) + (regs[reg(m.index)]*m.scale if m.index else 0)
    def read(o):
        if o.type == CS_OP_MEM: return get(addr(o),o.size)
        if o.type == CS_OP_REG: return regs[reg(o.reg)] & ((1<<(8*o.size))-1)
        return o.imm
    def write(o,v):
        if o.type == CS_OP_MEM: put(addr(o),v,o.size)
        else: regs[reg(o.reg)] = v & ((1<<(8*o.size))-1)
    pc = many if loop else single
    code = trading
    bounds = 0
    for _ in range(130):
        i = code[pc]
        pc += i.size
        op = i.mnemonic
        a,*args = i.operands
        if op.startswith('mov'):
            write(a,read(args[0]))
        elif op == 'lea': write(a,addr(args[0]))
        elif op == 'mul':
            product = regs['rax']*read(a)
            regs['rdx'],regs['rax'] = divmod(product,1<<64)
            overflow = regs['rdx'] != 0
        elif op == 'imul': write(a,read(args[0])*read(args[1]))
        elif op in ('add','sub','shl','shr'):
            l,r = read(a),read(args[0])
            if op == 'add': carry = l+r>M
            write(a,{'add':lambda:l+r,'sub':lambda:l-r,'shl':lambda:l<<r,'shr':lambda:l>>r}[op]())
        elif op in ('cmp','test'):
            l,r = read(a),read(args[0])
            zero = l == r if op=='cmp' else (l&r)==0
            below = l < r
        elif op == 'jo':
            if overflow: return 'mul'
        elif op == 'jb':
            if carry: return 'add'
        elif op == 'jae':
            bounds += 1
            if not below: return ('dex','book')[bounds-1]
        elif op == 'je':
            if code is consumer:
                assert vec(out)==(0,8,0)
                return f'{dexoff} {bookoff} {kind} {flag} {reason} {dex} {regs["rdx"]-V} {int(zero)}'
            if zero: pc = read(a)
        elif op == 'jne':
            assert code[read(a)].mnemonic=='inc'
            if not zero: return 'skip'
        elif op == 'call':
            if a.type == CS_OP_MEM:
                assert pc+i.disp==0x64e7b48
                assert [regs[k] for k in ('rdi','rsi','rdx','rcx')]==[S+0x4f0,S+0x770,val*10000+idx,S+0x490]
                put(regs['rdi'],tag)
                put(regs['rdi']+16,tail)
            elif target(i)==0x42320d0:
                assert get(regs['rdi'],2)==0x156
                dexoff = (regs['r13'] if loop else regs['r14'])-D
            elif target(i)==cancel:
                book,user,flag,world,events,reason = [regs[k] for k in ('rdi','rsi','rdx','rcx','r8','r9')]
                assert world==X and vec(events)==(0,8,0) and get(user,20)==get(U,20)
                kind = 'borrow' if user==U else 'copy'
                bookoff = book-B-(dexoff//512)*0x1000000
                for j,v in enumerate((7,V,length)): put(events+8*j,v)
            else:
                assert target(i)==flush and regs['rdx']==X
                out,dex = regs['rdi'],regs['rsi']
                assert vec(out)==(7,V,length) and out!=events
                if loop: assert out==user
                code,pc = consumer,flush
            for k in ('rax','rcx','rdx','rsi','rdi','r8','r9','r10','r11','xmm0'):
                if code is trading: regs.pop(k,None)
        elif op=='push': regs['rsp']-=8
        else: raise ValueError(hex(i.address),op)
    raise ValueError('slice exceeded')

rows = [(0,id,0,0,0,3,n,l) for id,n,l in [(0,1,0),(9999,10000,2),(10000,1,3),(20002,2,1),(30000,1,1),(M,0,0)]]
rows += [(1,1,2,t,q,3,3,2) for t in [0,1,2**32] for q in [0,1<<63]]
rows += [(1,b,j,0,0,3,n,0) for b,j,n in [(1,10000,1),(3,0,1),(0,4,4),(M,0,0),(M//10000,1616,0)]]
exe = Path('work/i3919b-model')
subprocess.run(['rustc','+1.95.0','--edition=2021','-O',root/'model.rs','-o',exe],check=True)
expected = subprocess.check_output([exe],input=''.join(' '.join(map(str,r))+'\n' for r in rows),text=True).splitlines()
assert len(rows)==len(expected)
for entry,sites,single,many,cancel,flush,unlink in families:
    wide = entry==0x5570660
    trading,consumer = body(entry),body(flush)
    for site in sites:
        parent = max(a for a in ends if a<=site)
        assert target(body(parent)[site])==entry
        print(f'{parent:x} @ {site:x} -> {entry:x}')
    assert target(body(cancel)[cancel+0x218])==unlink
    for start in (single,many):
        calls = [i for a,i in trading.items() if start<=a<start+0x200 and i.mnemonic=='call']
        for i in calls:
            print(hex(i.address),i.op_str)
            if i.operands[0].type!=CS_OP_MEM and target(i)==flush: break
    for r,want in zip(rows,expected):
        got = evaluate(r)
        assert got==want,(r,got,want)
        if wide: print(*r,'=>',got)
    print(hex(entry),len(rows),'equal')
    for i in list(trading.values()):
        if i.mnemonic=='call' and i.op_str==hex(cancel):
            prev = next(x for x in trading.values() if x.address+x.size==i.address)
            assert prev.op_str=='r9d, 0xd'
            patch = bytearray(prev.bytes)
            patch[-4] ^= 1
            trading[prev.address] = next(md.disasm(bytes(patch),prev.address))
            count = sum(evaluate(r)!=w for r,w in zip(rows,expected))
            assert count>0
            print(hex(prev.address),'reason 13 -> 12:',count,'differences')
            trading[prev.address]=prev
