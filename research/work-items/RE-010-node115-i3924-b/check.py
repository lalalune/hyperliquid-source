import csv, hashlib, itertools, subprocess, sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("checks require assertions")
f = open("artifacts/node/115/hl-node", "rb")
assert hashlib.file_digest(f, "sha256").hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sec = ELFFile(f).get_section_by_name(".text")
data = sec.data()
with open("work/index/node-115-fde.tsv") as idx:
    ends = {int(r["start_va"],16): int(r["end_va"],16) for r in csv.DictReader(idx, delimiter="\t")}
md = Cs(CS_ARCH_X86, CS_MODE_64)
def body(a):
    off = a-sec["sh_addr"]
    ins = list(md.disasm(data[off:off+ends[a]-a], a))
    assert ins[-1].address + ins[-1].size == ends[a]
    return ins

H,M,S,C = 0x4717440,0x3ee6740,0x3ee69c0,0x4472ea0
def calls(ins, dest):
    return [i for i,x in enumerate(ins) if x.mnemonic=="call" and x.op_str==hex(dest)]

def layout(dest, stride, key):
    ins = body(dest)
    ops = [(x.mnemonic,x.op_str) for x in ins]
    for op in [('mov','rax, qword ptr [rdx + 0x10]'),('mov','r9, qword ptr [rdx]'),
               ('mov','rdx, qword ptr [rdx + 8]'),('mov','rdi, qword ptr [r14 - 8]'),
               ('imul',f'rdi, rdi, {stride:#x}'),
               ('movdqu',f'xmm4, xmmword ptr [rdx + rdi + {key:#x}]'),
               ('movd',f'xmm5, dword ptr [rdx + rdi + {key+16:#x}]'),
               ('cmovne','rax, rcx')]:
        assert op in ops, op
    j = ops.index(('cmp','rdi, rax'))
    assert ins[j+1].mnemonic=='jae'
    error = int(ins[j+1].op_str,16)
    k = next(i for i,x in enumerate(ins) if x.address==error)
    x = ins[k+2]
    assert x.mnemonic=='call' and x.address+x.size+int(x.op_str.split()[-1][:-1],16)==0x64df620
    print(f'{dest:#x}..{ends[dest]:#x} stride={stride:#x} key={key:#x} index>=len->{error:#x}->{x.address:#x} slot=0x64df620')

layout(M,152,128)
layout(S,112,88)
cases = [''.join(t) for n in range(1,4) for t in itertools.product('01234',repeat=n)]
expected = subprocess.check_output([sys.argv[1]],input='\n'.join(cases)+'\n',text=True).splitlines()
assert len(expected)==len(cases)
for handler,a,A in [(0x283cc50,0x2c00e90,0x2c01570),(0x5869820,0x54ee070,0x54ef2c0),(0x5869b50,0x54ee690,0x54ef7b0)]:
    h = body(handler)
    entry, = calls(h,a)
    ins = body(a)
    by_va = {x.address:i for i,x in enumerate(ins)}
    print(f'{handler:#x} @{h[entry].address:#x}->{a:#x}..{ends[a]:#x}')
    labels = {H:'H',M:'M',S:'S',A:'A',C:'C'}
    edges = {i:name for dest,name in labels.items() for i in calls(ins,dest)}
    assert all(dest in ends for dest in labels)
    assert ''.join(edges[i] for i in sorted(edges))=='HMHSAC'
    for i in sorted(edges):
        print(f' {edges[i]} {ins[i].address:#x}->{ins[i].op_str}')
    for dest,key in [(M,128),(S,88)]:
        j, = calls(ins,dest)
        b = max(i for i in calls(ins,H) if i<j)
        block = [x.op_str for x in ins[b+1:j]]
        assert 'rsi, rax' in block
        base = 0xd0 if a==0x54ee690 else 0x50
        assert f'rdx, [rsp + {base:#x}]' in block
        for delta,reg in [(0,'rdx'),(8,'rcx'),(16,'r13' if dest==M else ('r14' if a==0x2c00e90 else 'rbx'))]:
            assert f'qword ptr [rsp + {base+delta:#x}], {reg}' in block
        for off in [key,key+16]:
            assert any(x.op_str.endswith(f'[rax + {off:#x}]') for x in ins[j:j+40])
    # Branch predicates in address order after the finish guard. Explore
    # only normal call returns; both outcomes of the entry branch.
    branches = [i for i,x in enumerate(ins) if a+0x2c<x.address<ins[calls(ins,C)[0]].address and x.mnemonic in ('je','jne')]
    assert len(branches)==12
    print(' predicates', ' '.join(f'{ins[i].address:x}/{ins[i].mnemonic}({ins[i-1].mnemonic} {ins[i-1].op_str})' for i in branches))
    def trace(case, occupied, flip=False):
        market = 0
        out = ''
        pc = branches[0]
        for _ in range(400):
            x = ins[pc]
            if pc in edges:
                out += edges[pc]
                if edges[pc]=='C': return out
            if x.mnemonic=='jmp':
                pc = by_va[int(x.op_str,16)]
                continue
            if x.mnemonic.startswith('j'):
                n = branches.index(pc)
                m,s = case[market],case[-1]
                if n==2: market += 1
                zero = [len(case)==1,m!='4',market==len(case)-1,m=='0',m in '12',m=='2',
                        s in '12',s=='0',s!='4',s=='2',occupied,len(case)==1][n]
                if (x.mnemonic=='je') == (zero ^ (flip and n==1)):
                    if n==11: return out
                    pc = by_va[int(x.op_str,16)]
                    continue
            pc += 1
        raise ValueError(case)
    for c,e in zip(cases,expected):
        for occ in (False,True):
            r=trace(c,occ)
            assert e==r,(c,e,r)
    wrong=trace('340',False,True)
    assert wrong!=trace('340',False)
    print(' 310 paths agree; 340 market JNE inverted:',trace('340',False),'->',wrong)
    empty = by_va[int(ins[branches[-1]].op_str,16)]
    fatal = next(x for x in ins[empty:] if x.mnemonic=='call')
    slot = fatal.address+fatal.size+int(fatal.op_str.split()[-1][:-1],16)
    assert slot==0x64df6a0
    print(f' zero count: {fatal.address:#x} slot={slot:#x}')
    def compatible(site, target):
        # Infer the expected row from the independent singleton fast path.
        singleton = next(x for x in ins[site:] if x.mnemonic=='movdqu' and '[rax +' in x.op_str)
        probe = next(x for x in body(target) if x.mnemonic=='movdqu' and '[rdx + rdi +' in x.op_str)
        return singleton.op_str.split()[-1] == probe.op_str.split()[-1]
    for dest,other in [(M,S),(S,M)]:
        site, = calls(ins,dest)
        assert compatible(site,dest) and not compatible(site,other)
        print(f' {ins[site].address:#x} wrong callee {other:#x} rejected by singleton key offset')
