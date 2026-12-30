"""MIT. RE-008 #3928. Compare emitted epoch drops along both paths of every branch."""
import contextlib
import io
from pathlib import Path
import runpy
import struct
import capstone

prior = Path(__file__).resolve().parent.parent/'epoch-cleanup-placement'
with contextlib.redirect_stdout(io.StringIO()) as log:
    ep = runpy.run_path(str(prior/'check.py'))
assert log.getvalue() == (prior/'offline.log').read_text(encoding="utf-8")
ds, node, sha = (ep[k] for k in ('ds','node','sha'))
print('RE-008 #3928 #115', ds['pair']['r']['DIGEST'], 'placement replay', sha(log.getvalue().encode()))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def decode(raw):
    code = {i.address:i for i in md.disasm(raw,0)}
    assert sum(i.size for i in code.values()) == len(raw)
    return code


def direct(i):
    return i.mnemonic.startswith('j') and i.operands[0].type == capstone.x86.X86_OP_IMM


def compare(src, dst, delta, fields):
    left, right = decode(src), decode(dst)
    seen = [set(),set()]
    pairs, jumps, refs = set(), [], []
    todo = [(0,0)]

    def advance(side, pc):
        code = (left,right)[side]
        trail = set()
        while True:
            assert pc in code and pc not in trail
            trail.add(pc)
            seen[side].add(pc)
            i = code[pc]
            if i.mnemonic == 'nop':
                pc += i.size
            elif direct(i) and i.mnemonic == 'jmp':
                pc = i.operands[0].imm
            else:
                return i

    # Compare sequences as units only when their complete instructions match
    # these independent zeroing operations and optional pointer transfer.
    def consume(side, pc, sequence):
        for op in sequence:
            i = advance(side,pc)
            assert i.mnemonic+' '+i.op_str == op
            pc = i.address+i.size
        return pc

    while todo:
        a,b = todo.pop()
        x,y = advance(0,a),advance(1,b)
        a,b = x.address,y.address
        if (a,b) in pairs:
            continue
        pairs.add((a,b))
        if a-delta in (397,478):
            zero = ['xor eax, eax','xor ebx, ebx']
            move = ['mov rdi, rax'] if a-delta == 397 else []
            todo.append((consume(0,a,move+zero),consume(1,b,zero[1:]+move+zero[:1])))
            continue
        if direct(x):
            assert direct(y)
            xt,xf = x.operands[0].imm,a+x.size
            yt,yf = y.operands[0].imm,b+y.size
            if x.mnemonic != y.mnemonic:
                assert {x.mnemonic,y.mnemonic} == {'jb','jae'}
                yt,yf = yf,yt
            jumps.append((a,b,x.mnemonic,y.mnemonic,xt,yt,xf,yf))
            todo.extend([(xt,yt),(xf,yf)])
        else:
            assert x.bytes == y.bytes, (a,b,x.mnemonic,y.mnemonic)
            for p in fields:
                if a <= p < a+x.size:
                    assert p+4 == a+x.size and b-a == fields[p]-p
                    refs.append(p)
            if x.mnemonic not in ('ret','ud2'):
                todo.append((a+x.size,b+y.size))
    return pairs,sorted(jumps),seen,sorted(refs)


def analyze(va, name, n, delta, plan):
    raw, rel = ds['f']['body'](ds['objs'],name)
    actual = node.read(va,n)
    assert len(raw) == n-16
    print(ep['frames'][va],name,'Rust',len(raw),raw.hex(),'node',n,actual.hex())
    # Compare references at corresponding PCs. Keep source and target extents.
    placed = bytearray(raw)
    fields = {}
    for (p,kind,addend,label),(role,dest) in zip(rel,plan,strict=True):
        q = p if p < 300 else p+16
        assert role in label and addend == -4
        assert kind == (2 if role == 'anon.' else 9 if role in ('_rjem_sdallocx','unwrap_failed','panic_in_cleanup') else 4)
        assert raw[p:p+4] == bytes(4)
        expected = struct.pack('<i',dest-va-q-4)
        assert actual[q:q+4] == expected
        print('edge',p,q,kind,addend,label,hex(dest),expected.hex())
        fields[p] = q
        placed[p:p+4] = expected
    src = bytes(placed)
    pairs,jumps,seen,refs = compare(src,actual,delta,fields)
    print('branch pairs and corresponding successors',jumps)
    print('visited',list(map(len,seen)),'paired steps',len(pairs),'visited fields',refs)
    for side,buf in enumerate((src,actual)):
        unused = [(p,i.mnemonic) for p,i in decode(buf).items() if p not in seen[side] and i.mnemonic!='nop']
        print('outside entry walk',side,unused)
    tail = 1206 if delta else 1047
    assert src[tail:] == actual[tail+16:]
    assert refs == [p for p in fields if p < tail]
    for side,buf in enumerate((src,actual)):
        assert all(i.mnemonic == 'nop' or pc in seen[side] or pc >= tail+16*side
                   for pc,i in decode(buf).items())
    assert len(pairs) == (275 if delta else 228)
    assert {(x-delta,y-delta) for x,y,m,k,*_ in jumps if m!=k} == {(393,393),(409,754)}
    # Independently perturb a condition, child offset, zeroing register,
    # length offset, null branch and every visited external reference.
    for pos in [393+delta,371+delta,485+delta,494+delta,519+delta]+[fields[p] for p in refs]:
        bad = bytearray(actual)
        bad[pos] ^= 1
        try:
            compare(src,bytes(bad),delta,fields)
        except AssertionError:
            print('rejected target flip',pos)
        else:
            raise AssertionError(pos)
    return src,actual,fields,delta


tree = ds['callee'](ds['callee'](ds['insert'],351),53)
tree_plan = [(ep['roles'][i],ep['prediction'][i]) for i in (0,1,2,5,7,8)]
t = analyze(ep['tree'],tree,1065,0,tree_plan)
s = analyze(ep['snapshot'],ep['name'],1277,80,list(zip(ep['roles'],ep['prediction'])))
