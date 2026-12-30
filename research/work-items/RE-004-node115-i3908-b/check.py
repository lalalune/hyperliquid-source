"""Static transfer functions for the selected #115 blocks. No native target execution."""
import hashlib
import subprocess
import sys
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_REG, X86_REG_RIP
from elftools.elf.elffile import ELFFile

digest = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
f = open('artifacts/node/115/hl-node', 'rb')
assert hashlib.file_digest(f, 'sha256').hexdigest() == digest
elf = ELFFile(f)
section = elf.get_section_by_name('.text')
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
roots = (0x2894640, 0x517a600)
wire, side = 0x46aae30, 0x3c087b0
sizes = {roots[0]:104, roots[1]:104, wire:526, side:338, 0x46aac00:558}
code = {}
print('RE-004 #3908', digest)
for line in Path('work/index/node-115-fde.tsv').read_text(encoding="utf-8").splitlines()[1:]:
    start, end, size, sec, *_ = line.split('\t')
    a = int(start, 16)
    if a in sizes:
        assert sec == '.text' and int(end,16)-a == int(size) == sizes[a]
        f.seek(section['sh_offset'] + a - section['sh_addr'])
        ins = list(md.disasm(f.read(int(size)), a))
        assert ins[-1].address + ins[-1].size == int(end,16)
        code.update((i.address,i) for i in ins)
        print('FDE', start, end)
slots = {r['r_offset']:r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
         if r['r_info_type']==8 and r['r_offset'] in (0x64e5a60,0x64df620)}
assert slots == {0x64e5a60:side, 0x64df620:0x1680cbf}
for site in (0x289465a,0x517a61a,0x46aae72,0x46aac6f,0x46ab038):
    i = code[site]
    op = i.operands[0]
    assert i.mnemonic == 'call'
    if op.type == X86_OP_IMM:
        dest = op.imm
        assert dest == wire
    else:
        assert op.mem.base == X86_REG_RIP
        dest = slots[site+i.size+op.mem.disp]
        assert dest == (side if site != 0x46ab038 else 0x1680cbf)
    print(hex(site), i.bytes.hex(), i.op_str, '->', hex(dest))

U = 2**64-1
OUT, INNER, META, PAIRS, INDEX, ROW = (x<<40 for x in range(1,7))

def trace(pc, v, mutation=None):
    pair,length,token,n,key,ident,m,row,a,b = v
    mem = {}
    if mutation == 'swap-sides':
        a,b = b,a
    def put(addr, val, width=8):
        for j in range(width):
            mem[addr+j] = val >> (8*j) & 255
    def get(addr, width=8):
        return int.from_bytes(bytes(mem[addr+j] for j in range(width)), 'little')
    for addr,val in [(META+8,PAIRS),(META+16,length),(PAIRS+32*pair,token),
                     (META+0x50,INDEX),(META+0x58,n),(INDEX+8,key),(INDEX+16,ident),
                     (META+0xe0,ROW),(META+0xe8,m),(ROW+0x98,row),(ROW+24,a),(ROW+56,b)]:
        put(addr,val)
    payload = int.from_bytes(bytes(range(32)), 'little')
    put(INNER,payload,32)
    regs = dict(rsp=0x100008,rdi=OUT,rsi=pair,rdx=META,rcx=INNER,
                r9=0,r8=0,rax=0,rbx=0,rbp=0,r12=0,r13=0,r14=0,r15=0)
    def reg(r):
        name = md.reg_name(r)
        return {'al':'rax','dil':'rdi','r14b':'r14','r8b':'r8','r9d':'r9'}.get(
            name, 'r'+name[1:] if name.startswith('e') else name)
    def addr(o):
        x = o.mem
        return (regs[reg(x.base)] + (regs[reg(x.index)]*x.scale if x.index else 0) + x.disp) & U
    def read(o):
        if o.type == X86_OP_IMM:
            return o.imm & ((1<<(8*o.size))-1)
        if o.type == X86_OP_REG:
            return regs[reg(o.reg)] & ((1<<(8*o.size))-1)
        return get(addr(o),o.size)
    def write(o,x):
        mask = (1<<(8*o.size))-1
        if o.type == X86_OP_REG:
            k = reg(o.reg)
            regs[k] = (x & mask) | (regs[k] & ~mask if o.size < 4 else 0)
        else:
            put(addr(o),x,o.size)
    def push(x):
        regs['rsp'] -= 8
        put(regs['rsp'],x)
    def pop():
        regs['rsp'] += 8
        return get(regs['rsp']-8)
    calls = []
    for _ in range(300):
        i = code[pc]
        op, args = i.mnemonic, i.operands
        pc += i.size
        regs["rip"] = pc
        if op == 'ret':
            if not calls:
                assert get(OUT+8,32) == payload and regs['rsp']==0x100008
                return f'{status} {get(OUT,2):x}/{get(OUT+4,4):08x}'
            if calls.pop() == side:
                p = regs['rax']
                tag = get(p+8,1)
                data = '-' if tag==2 else get(p,1 if tag==3 else 8)
                status = f'{tag}/{data}'
                if mutation == 'error-as-side' and tag==3:
                    put(p,0)
                    put(p+8,1,1)
            pc = pop()
            continue
        d = args[0]
        if op == 'push': push(read(d))
        elif op == 'pop': write(d,pop())
        elif op == 'call':
            dest = read(d) if d.type==X86_OP_IMM else slots[pc+d.mem.disp]
            if dest == 0x1680cbf:
                assert (regs['rdi'],regs['rsi'],regs['rdx']) == (pair,length,0x6492f08)
                return 'bounds'
            assert dest in (wire,side)
            calls.append(dest)
            push(pc)
            pc = dest
        elif op in ('mov','movups','movzx'): write(d,read(args[1]))
        elif op == 'lea': write(d,addr(args[1]))
        elif op == 'mul':
            product = regs['rax'] * read(d)
            regs['rax'],regs['rdx'] = product & U,product>>64
            overflow = product > U
        elif op in ('add','sub','cmp','xor','test','shr','shl'):
            x,y = read(d),read(args[1])
            mask = (1<<(8*d.size))-1
            if op == 'add': val = x+y
            elif op in ('sub','cmp'): val = x-y
            elif op == 'xor': val = x^y
            elif op == 'test': val = x&y
            elif op == 'shr': val = x>>y
            else: val = x<<y
            zero = (val & mask)==0
            carry = val < 0 or val > mask
            if op not in ('cmp','test'): write(d,val)
        elif op == 'jmp': pc = read(d)
        elif op == 'jo':
            if overflow: pc = read(d)
        else:
            cond = op.removeprefix('j').removeprefix('cmov').removeprefix('set')
            yes = {'e':zero,'ne':not zero,'b':carry,'ae':not carry,'be':carry or zero}[cond]
            if op.startswith('set'): write(d,int(yes))
            elif op.startswith('cmov'):
                if yes: write(d,read(args[1]))
            elif op.startswith('j'):
                if yes: pc = read(d)
            else: raise ValueError(op)
    raise ValueError('unexpected loop')

cases = {}
def case(name,p=7,k=31,ident=42,n=1,m=1,row=None,a=31,b=32,length=None):
    cases[name] = (p,p+1 if length is None else length,31,n,k,ident,m,
                   ident if row is None else row,a,b)

case('first')
case('second',a=32,b=31)
case('both',b=31)
case('wrong-index',k=32)
case('missing-row',m=0)
case('wrong-row',row=41)
case('wrong-sides',a=33)
case('bounds',length=7)
for pair in (0,99999,100000,99999999,100000000,2**32-2,2**32-1,2**32):
    case(f'empty-{pair}',p=pair,n=0)
case('override-gap',p=100000)
case('error-gap',p=100000,m=0)
for ident in (0,419496729,419496730,U//10,U//10+1,U):
    case(f'outcome-{ident}',ident=ident,a=0,b=31)
raw = ''.join(' '.join(map(str,v))+'\n' for v in cases.values())
rust = subprocess.check_output([sys.argv[1]], input=raw,text=True).splitlines()
print('fixture #115-left #115-right Rust')
for (name,v),want in zip(cases.items(),rust,strict=True):
    left,right = [trace(root,v) for root in roots]
    print(name,left,right,want)
    assert left == right == want
for name,changed,mutation in [('wrong-row',cases['wrong-row'],'error-as-side'),
                              ('first',cases['first'],'swap-sides')]:
    expected = rust[list(cases).index(name)]
    observed = trace(roots[0],changed,mutation)
    assert observed != expected
    print('rejected',mutation,name,observed,'expected',expected)
