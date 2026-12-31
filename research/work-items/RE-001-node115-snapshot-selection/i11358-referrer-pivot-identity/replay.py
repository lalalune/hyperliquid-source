"""Static operand analysis, no execution of captured code."""
from pathlib import Path
from itertools import product
from hashlib import sha256
import runpy

lib = runpy.run_path(str(Path(__file__).resolve().parent.parent /
                         'i11358-referrer-merge-order/replay.py'))
ins, show, frame, rip, corrupt = (lib[k] for k in 'ins show frame rip corrupt'.split())
for f in (0xf2da70, 0xf2f3cc, 0xf309a4):
    frame(f)
deltas = (0, 0x1d6e0)
for d in deltas:
    show(0x4e73d53+d, 0x4e73e3f+d)
    show(0x4e7411e+d, 0x4e74129+d)
show(0x4e6600b, 0x4e660bc)


def selector(code, start, regs, saved, first, join, result):
    # Verify three ordered comparisons and derive conditional pointer selection.
    a,b,c = regs
    pc = start

    def take(op, operands=None):
        nonlocal pc
        i = code[pc]
        pc += i.size
        assert i.mnemonic == op and (operands is None or i.op_str == operands)
        return i

    inline = start != 0x4e66076
    slot = 'r14' if inline else 'r12'

    def load():
        i = take('mov')
        assert i.op_str.startswith(slot+', ') and rip(i) == 0x64dfb50

    def args(x,y):
        take('mov','edx, 0x14')
        take('mov','rdi, '+x)
        take('mov','rsi, '+y)

    if not inline:
        load()
    args(a,b)
    if inline:
        load()
    take('call',slot)
    take('mov',first+', eax')
    args(a,c)
    take('call',slot)
    if inline:
        take('mov',saved+', '+first)
    take('xor','eax, '+first)
    if inline:
        take('mov','rbx, qword ptr [rsp + 0x40]')
        take('mov',result+', '+a)
    branch = take('js')
    assert branch.operands[0].imm == join
    args(b,c)
    assert rip(take('call')) == 0x64dfb50
    take('xor','eax, '+saved)
    take('cmovs',b+', '+c)
    take('mov',result+', '+b)
    if inline:
        assert take('jmp').operands[0].imm == join
    else:
        assert pc == join
        take('mov','rax, r15')

    def choose(keys, indices):
        x,y,z = indices
        ab = keys[x] < keys[y]
        if ab ^ (keys[x] < keys[z]):
            return x
        return z if ab ^ (keys[y] < keys[z]) else y
    return choose


def proof(code, verbose=False):
    recursive = selector(code,0x4e66076,('r15','r14','rbx'),'ebp','ebp',0x4e660b9,'r15')
    for d in deltas:
        def at(va):
            return code[va+d]

        inline = selector(code,0x4e73d75+d,('r15','r13','rbp'),
                          'dword ptr [rsp + 0x20]','ebx',0x4e73de1+d,'rcx')
        assert at(0x4e73d6f).op_str == 'r12, 0x40'
        assert at(0x4e73d73).mnemonic == 'jae'
        assert at(0x4e73d73).operands[0].imm == 0x4e73dd0+d
        assert at(0x4e73dd9).operands[0].imm == 0x4e66000
        assert at(0x4e73dde).op_str == 'rcx, rax'
        assert at(0x4e73de8).op_str == 'rdx, r15'
        shift = at(0x4e73deb).operands[1].imm
        inverse = at(0x4e73def).operands[1].imm
        assert at(0x4e73df9).op_str == 'rdx, rax'
        assert shift == 4 and 5*inverse % 2**64 == 1
        assert at(0x4e73dfd).op_str == 'qword ptr [rsp + 0x30], rdx'
        assert at(0x4e73e19).op_str == 'qword ptr [rsp + 0x58], rcx'
        vectors, stack = {}, {}
        pc = 0x4e73e02+d
        while pc < 0x4e73e3f+d:
            i = code[pc]
            pc += i.size
            dest,src = i.operands
            if i.mnemonic == 'movups':
                assert i.reg_name(src.mem.base) == 'rcx' and not src.mem.index
                vectors[dest.reg] = range(src.mem.disp,src.mem.disp+16)
            elif i.mnemonic == 'movaps':
                assert i.reg_name(dest.mem.base) == 'rsp' and not dest.mem.index
                stack.update(enumerate(vectors[src.reg],dest.mem.disp))
            else:
                assert i.address == 0x4e73e19+d
        assert stack == dict(enumerate(range(80),0x70))
        assert at(0x4e7411e).op_str == 'r9, [rsp + 0x70]'
        assert lib['slots'][rip(at(0x4e74123))] == 0x4e73cd0+d

        # Check intervening explicit stack stores on the ordinary path.
        cs = lib['cs']
        for va,i in code.items():
            if not 0x4e73e3f+d <= va < 0x4e7411e+d:
                continue
            for op in i.operands:
                if op.type == cs.CS_OP_MEM and op.access & cs.CS_AC_WRITE:
                    if i.reg_name(op.mem.base) == 'rsp':
                        assert not op.mem.index
                        assert op.mem.disp+op.size <= 0x70 or op.mem.disp >= 0xc0

        def offsets(shr, lea, shl, mul):
            assert [i.mnemonic for i in (shr,lea,shl,mul)] == ['shr','lea','shl','imul']
            step = 1 << shr.operands[1].imm
            mid = (1+lea.operands[1].mem.scale) << shl.operands[1].imm
            last = mul.operands[2].imm
            assert (step,mid,last) == (8,320,560)
            return step, (0,mid//80,last//80)

        outer = offsets(at(0x4e73d56),at(0x4e73d5a),at(0x4e73d5e),at(0x4e73d65))
        inner = offsets(code[0x4e6601a],code[0x4e66025],code[0x4e66021],code[0x4e6602d])
        assert code[0x4e66014].op_str == 'rcx, 8'
        assert code[0x4e66018].mnemonic == 'jb'
        for call in (0x4e6603e,0x4e66054,0x4e6606e):
            assert code[call].operands[0].imm == 0x4e66000

        # Independent oracle: rank by key then descending original row.
        def rank(keys, ix):
            return sorted(ix,key=lambda j:(keys[j],-j))[1]

        for n in (33,63,64,71,511,512,4095,4096):
            def tree(base, width):
                if width < 8:
                    return base
                step, factors = outer if width == n else inner
                q = width//step
                return tuple(tree(base+t*q,q) for t in factors)

            def reduce(node, pick):
                if isinstance(node,int):
                    return node
                return pick(keys,tuple(reduce(x,pick) for x in node))

            def leaves(node):
                if isinstance(node,int):
                    return [node]
                return sum(map(leaves,node),[])

            root = tree(0,n)
            ids = leaves(root)
            assert ids == sorted(set(ids)) and ids[-1] < n
            cases = (product(range(3), repeat=len(ids)) if len(ids) <= 9 else
                     ([((j*j+k*j+k*k+3)%37 if k else 0) for j in ids] for k in range(32)))
            digest = sha256()
            for count,values in enumerate(cases,1):
                keys = dict(zip(ids,values))
                chosen = reduce(root,inline if n < 64 else recursive)
                assert (80*chosen >> shift)*inverse % 2**64 == reduce(root,rank)
                digest.update(chosen.to_bytes(2,'little'))
                if count == 1:
                    same = chosen
            if verbose:
                print(hex(0x4e73cd0+d),n,len(ids),count,'equal',same,digest.hexdigest(), flush=True)


proof(ins,True)
corrupt(proof,0x4e73dbf,'4c0f48ed','4c0f49ed')
corrupt(proof,0x4e6609d,'781a','791a')
corrupt(proof,0x4e73deb,'48c1ea04','48c1ea03')
corrupt(proof,0x4e73e3a+0x1d6e0,'0f29442470','0f29442460')
corrupt(proof,0x4e6602d,'4c69e930020000','4c69e9e0010000')
corrupt(proof,0x4e73d6f,'4983fc40','4983fc41')
