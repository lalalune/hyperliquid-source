import hashlib, struct, subprocess, pathlib
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

root = pathlib.Path(__file__).parent.relative_to(pathlib.Path.cwd())
file = open('artifacts/node/115/hl-node','rb')
data = file.read()
digest = hashlib.sha256(data).hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('RE-011 #3922',digest,'python3',root/'replay.py')
elf = ELFFile(file)
ends = {int(x,16):int(y,16) for x,y,*_ in
        [l.split() for l in open('work/index/node-115-fde.tsv').readlines()[1:]]}
cs = Cs(CS_ARCH_X86,CS_MODE_64)
cs.detail = True

def read(a,n):
    off = next(elf.address_offsets(a,n))
    return data[off:off+n]

def decode(a,raw=None):
    l = list(cs.disasm(raw or read(a,ends[a]-a),a))
    assert l[-1].address+l[-1].size == ends[a]
    return l

def builder(t,raw=None):
    l = decode(t,raw)
    ins = {x.address:x for x in l}
    todo = [(t,('rdi',),None,None)]
    seen, returns = set(),set()
    while todo:
        state = todo.pop()
        if state in seen:
            continue
        seen.add(state)
        pc,aliases,ext,flag = state
        x = ins[pc]
        m,o = x.mnemonic,x.op_str
        if m == 'ret':
            assert ext and flag, (hex(pc),ext,flag)
            returns.add((ext,flag,pc))
            continue
        nxt = [pc+x.size]
        if m.startswith('j'):
            if m=='jmp':
                nxt=[]
            if o.startswith('0x'):
                nxt.append(int(o,16))
            else:
                i=l.index(x)
                lea=l[i-3]
                assert [v.mnemonic for v in l[i-3:i]]==['lea','movsxd','add']
                base=lea.address+lea.size+lea.disp
                nxt=[base+y for y in struct.unpack('<8i',read(base,32))]
        a=set(aliases)
        for r in x.regs_access()[1]:
            a.discard(x.reg_name(r))
        if m=='call':
            a.difference_update('rax rcx rdx rdi rsi r8 r9 r10 r11'.split())
        if m.startswith('mov') and ', ' in o:
            dst,src=o.split(', ',1)
            a.discard(dst)
            if m=='mov' and src in aliases:
                a.add(dst)
            for reg in aliases:
                if dst==f'qword ptr [{reg} + 0x28]':
                    ext=pc if src=='0' else None
                if dst==f'byte ptr [{reg} + 0x30]':
                    flag=pc if src=='0' else None
        for addr in nxt:
            todo.append((addr,tuple(sorted(a)),ext,flag))
    assert len(returns)==3,returns
    return sorted(returns)

def project(l,j,k,incoming):
    base, = [x.disp for x in l[k-6:k] if x.mnemonic=='lea' and x.op_str.startswith('rdi, [rsp')]
    stack = {base+8*i:v for i,v in enumerate([1,2,3,4,5,0,0])}
    regs = {}
    out = {}
    for x in l[k+1:j-3]+l[j+5:j+20]:
        m,o=x.mnemonic,x.op_str
        assert m.startswith('mov'),(m,o)
        dst,src=o.split(', ')
        if src=='qword ptr [rbx + 0x38]':
            val=incoming
        elif '[rsp' in src:
            val=stack.get(x.disp)
        else:
            val=regs.get('ebp' if src=='bpl' else src)
        if '[rsp' in dst:
            stack[x.disp]=val
        elif '[rax' in dst:
            out[x.disp]=val
            if x.disp==48:
                break
        else:
            regs[dst]=val
    assert regs['r14']==0, 'cleanup reachable'
    assert [x.mnemonic for x in l[j-3:j+5]]==['test','je','mov','call','mov','mov','xor','call']
    assert l[j-3].op_str=='r14, r14' and int(l[j-2].op_str,16)==l[j+5].address
    assert [l[j+i].op_str for i in (-1,1,2,3)]==['rdi, r14','esi, 0x20','rdi, r14','edx, edx']
    assert l[j+4].address+l[j+4].size+l[j+4].disp==0x64df4a0
    return base,[out[i] for i in range(0,49,8)]

exe='work/i3922-b-model'
subprocess.run(['rustc','+1.95.0','-O',root/'model.rs','-o',exe],check=True)
model=[list(map(int,line.split())) for line in subprocess.check_output([exe]).splitlines()]
print('Rust',model)
builders={}
for a in [0x2d07e10,0x2d0ab90,0x2d058b0,0x2d04540,0x2d062f0,0x2d06f90,0x2d087e0,0x2d0bee0]:
    l=decode(a)
    j,=[i for i,x in enumerate(l) if x.mnemonic=='call' and x.op_str=='0x2f19d90']
    k=max(i for i in range(j) if l[i].mnemonic=='call')
    t=int(l[k].op_str,16)
    if t not in builders:
        builders[t]=builder(t)
        print(f'{t:x}..{ends[t]:x} ext,flag,ret',*[','.join(map(hex,row)) for row in builders[t]])
    rows=[project(l,j,k,v) for v in (0,56)]
    assert [r for _,r in rows]==model
    print(f'{a:x}..{ends[a]:x} {l[k].address:x}->{t:x} rsp+{rows[0][0]:x} skip {l[j].address:x}->2f19d90',rows[1][1])
assert len(builders)==6
# Corrupt the last immediate byte of the first extension clear.
pc=builders[t][0][0]
raw=bytearray(read(t,ends[t]-t))
x=next(x for x in decode(t) if x.address==pc)
raw[pc-t+x.size-1]=1
try:
    builder(t,bytes(raw))
except AssertionError as e:
    print(hex(pc),'corrupt extension clear rejected',e)
else:
    raise AssertionError('accepted nonnull extension')
x=l[j-4]
raw=bytearray(read(a,ends[a]-a))
raw[x.address-a+x.disp_offset]-=8
try:
    project(decode(a,bytes(raw)),j,k,56)
except AssertionError as e:
    assert str(e)=='cleanup reachable'
    print(hex(x.address),'load +32 instead of +40 rejected',e)
else:
    raise AssertionError('accepted shifted load')
