"""Static Linux x86-64 #115 comparison. No captured execution."""
from pathlib import Path
from subprocess import check_output
import runpy
import sys

root = Path(__file__).resolve().parents[1]
lib = runpy.run_path(str(root/'i11358-referrer-storage/replay.py'))
cs, frame, ins, bodies, slots, show, md = (
    lib[k] for k in 'cs frame ins bodies slots show md'.split())
print('RE-001 #11358', lib['digest'], sys.version.split()[0], cs.__version__, flush=True)
print(check_output(['readelf','--version'], text=True).splitlines()[0], flush=True)
imports = {}
for line in check_output(['readelf','-Wr','artifacts/node/115/hl-node'], text=True).splitlines():
    parts = line.split()
    if 'R_X86_64_GLOB_DAT' in parts and int(parts[0],16) in (0x64dfb50,0x64df508):
        print(line, flush=True)
        imports[int(parts[0],16)] = parts[4]
assert imports == {0x64dfb50:'memcmp@GLIBC_2.2.5',0x64df508:'memcpy@GLIBC_2.14'}


def rip(i):
    assert any(o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP
               for o in i.operands)
    return i.address+i.size+i.disp


def compare(a,b,links,code):
    x,y = bodies[a],bodies[b]
    assert len(x) == len(y)
    k = masked = calls = 0
    while k < len(x):
        i,j = code[a+k],code[b+k]
        assert i.size == j.size
        if i.mnemonic == 'call' and i.operands[0].type == cs.CS_OP_IMM:
            u,v = i.operands[0].imm,j.operands[0].imm
            pos = i.imm_offset
            assert i.imm_size == j.imm_size == 4
        elif any(o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP
                 for o in i.operands):
            u,v = rip(i),rip(j)
            pos = i.disp_offset
            assert i.disp_size == j.disp_size == 4
        else:
            assert i.bytes == j.bytes
            k += i.size
            continue
        assert i.bytes[:pos] == j.bytes[:pos] and i.bytes[pos+4:] == j.bytes[pos+4:]
        assert links.get(u,u) == v
        print(f'{a+k:x} {i.bytes.hex()} {b+k:x} {j.bytes.hex()} mask +{k+pos:x}/4',
              i.mnemonic,hex(u),hex(v),*(imports.get(t) or hex(slots.get(t,t)) for t in (u,v)), flush=True)
        masked += 4
        calls += i.mnemonic == 'call'
        k += i.size
    diffs = [i for i,(l,r) in enumerate(zip(x,y,strict=True)) if l!=r]
    print('diff',*diffs, flush=True)
    print('raw',k-len(diffs),'of',k,'unmasked equal',k-masked,'masked',masked,'call operands',calls, flush=True)


def corrupt(test, a, old, new):
    i = ins[a]
    assert i.bytes.hex() == old
    j, = md.disasm(bytes.fromhex(new),a)
    assert j.size == i.size
    try:
        test(ins | {a:j})
    except AssertionError:
        print('rejected',hex(a),old,new, flush=True)
        return
    raise AssertionError('control escaped')


def decisions(code, verbose=False):
    for delta in (0,0x4120):
        for addr,branch in [(0x4f9c836,'js'),(0x4f9c874,'js'),(0x4f9c8e4,'jns')]:
            assert code[addr+delta].mnemonic == branch
        for backward,addr in enumerate((0x4f9ccc8,0x4f9cc31)):
            i = code[addr+delta]
            assert i.mnemonic in ('cmovns','cmovs','cmovg')
            assert i.op_str == ('rdx, rbx','rbx, r15')[backward]
            base = ('rdx','rbx')[backward]
            out = ('r13','r14')[backward]
            lanes, copied = {}, {}
            pc = (0x4f9cccf,0x4f9cc35)[backward]+delta
            for _ in range(10):
                op = code[pc]
                assert op.mnemonic == 'movups'
                d,s = op.operands
                if d.type == cs.CS_OP_REG:
                    assert op.reg_name(s.mem.base)==base and not s.mem.index
                    lanes[d.reg] = range(s.mem.disp,s.mem.disp+16)
                else:
                    assert op.reg_name(d.mem.base)==out and not d.mem.index
                    copied.update(enumerate(lanes[s.reg],d.mem.disp))
                pc += op.size
            assert copied == dict(enumerate(range(80)))
            for sign in (-1,0,1):
                taken = {'cmovns':sign>=0,'cmovs':sign<0,'cmovg':sign>0}[i.mnemonic]
                side = ('LR' if backward else 'RL')[taken]
                assert side == ('R' if (sign >= 0 if backward else sign < 0) else 'L')
                if verbose:
                    print(hex(i.address),'back' if backward else 'front',sign,side,len(copied), flush=True)


if __name__ == '__main__':
    for f in (0x1311674,0x130f7dc,0xf3a9d8,0xf3aba0):
        frame(f)
    for a,b in ((0x4f4099e,0x4f9c660),(0x4f39cce,0x4fa0780)):
        assert lib['destination'](ins[a]) == b
        show(a,a+5)
    assert (slots[0x64eb3d0],slots[0x64eb600]) == (0x4e73cd0,0x4e913b0)
    compare(0x4f9c660,0x4fa0780,{0x64eb3d0:0x64eb600},ins)
    for a,b in [(0x4f9c81d,0x4f9c882),(0x4f9c8d0,0x4f9c8f2),(0x4f9c908,0x4f9c921),
                (0x4f9ca30,0x4f9ca47),(0x4f9cba6,0x4f9cd29)]:
        show(a,b)
    decisions(ins,True)
    corrupt(decisions,0x4f9ccc8,'480f49d3','480f4fd3')
    corrupt(decisions,0x4f9cc31,'490f49df','490f4fdf')
    corrupt(decisions,0x4f9c8e4,'790f','780f')
    corrupt(decisions,0x4f9cc5b,'410f114640','410f114630')
