"""RE-009: compare complete history iterator bodies in the owning Rust layout."""
from pathlib import Path
import runpy
import tempfile
import subprocess

here = Path(__file__).resolve().parent
prev = runpy.run_path(str(here.parent / 'demotion-nested/check.py'))
base, run, sha, body, decode, nested, fallback, large, small = (
    prev[k] for k in 'base run sha body decode nested fallback large small'.split())
assert __debug__

def build(source, limit=True):
    with tempfile.TemporaryDirectory(dir='work') as td:
        root = Path(td)
        (root/'layout.rs').write_text(source, encoding="utf-8")
        subprocess.run(['rustc','--crate-type=staticlib','--emit=obj','-Copt-level=3',
                        '-Clto=thin','-Coverflow-checks=yes','-Csave-temps',*(['-Cllvm-args=-dse-memoryssa-walklimit=1'] if limit else []), 'layout.rs'],
                       cwd=root, check=True)
        obj, = root.glob('*layout*-cgu.*.rcgu.o')
        symbols = run('nm','-S',obj).splitlines()
        relocs = run('readelf','-Wr',obj)
        def section(name):
            out = root/'bytes'
            run('objcopy','--dump-section',name+'='+str(out),obj)
            b = out.read_bytes()
            out.unlink()
            return b
        def records(name):
            block = relocs.split("Relocation section '.rela"+name+"'")[1].split('\n\n')[0]
            return [l.split() for l in block.splitlines()[2:]]
        result = {}
        for a, key in [(nested,'layout..Nested'),(fallback,'layout..Map$LT$12_usize'),
                       (large,'dying_next'),(small,'dying_next')]:
            names = ['.text.'+l.split()[-1] for l in symbols if key in l]
            if a in (large, small):
                # Bind the Rust iterator using the actual next wrapper relocation.
                wrapper = '.text.next_'+('large' if a == large else 'small')
                name, = [r[4] for r in records(wrapper) if r[4] in names]
            else:
                name, = names
            result[a] = name, section(name), records(name)
        return result, section('.gcc_except_table.'+result[nested][0][6:])


def descent(raw, start, height):
    # Interpret the two straight-line load loops, without executing machine code.
    ops = decode(0, raw)
    regs = dict(rax=height,rdi=0x10000,r15=0x10000, r12=height, r14=3, rsi=0x200, r13=0x100)
    reads, writes = [], {}
    def val(o):
        if o.type == 1:
            return regs[i.reg_name(o.reg)]
        if o.type == 2:
            return o.imm
        m = o.mem
        return regs[i.reg_name(m.base)] + m.disp + (regs[i.reg_name(m.index)] * m.scale if m.index else 0)
    pc = start
    for _ in range(200):
        if pc == 0x2bd:
            return reads, writes
        i = ops[pc]
        pc += i.size
        op, args = i.mnemonic, i.operands
        if op == 'nop':
            continue
        dst = i.reg_name(args[0].reg) if args[0].type == 1 else None
        if op in ('jmp','je','jne','jb','jae'):
            if op == 'jmp' or {'je':z, 'jne':not z, 'jb':lt, 'jae':not lt}[op]:
                pc = val(args[0])
        elif op in ('mov','lea'):
            n = val(args[1])
            if op == 'mov' and args[1].type == 3:
                reads.append(n)
                n = 0x10000 * (len(reads)+1)
            if dst:
                regs[dst] = n
            else:
                assert val(args[0]) not in writes
                writes[val(args[0])] = n
        elif op in ('cmp','test'):
            a,b = map(val,args)
            z,lt = a == b if op == 'cmp' else not (a & b), a < b
        elif op == 'xor':
            assert args[0].reg == args[1].reg
            regs[{'r8d':'r8','edx':'rdx'}[dst]] = 0
        else:
            a = val(args[0])
            b = 1 if op == 'inc' else val(args[1])
            regs[dst] = {'inc':a+1,'add':a+b,'sub':a-b,'and':a&b}[op]
            z = regs[dst] == 0
    raise AssertionError('loop')


def check(a, target, built):
    name, raw, records = built[a]
    print(name, sha(raw), raw.hex())
    assert len(raw) == len(target) == 938
    ops = decode(a,target)
    refs = {k+i.disp_offset:i.address+i.size+i.disp for k,i in ops.items() if 'rip' in i.op_str}
    normalized = bytearray(target)
    for offset,_,kind,_,sym,sign,n in records:
        pos = int(offset,16)
        addr = refs.pop(pos)
        print(offset, kind, sym, sign, n, '=>', hex(addr))
        assert (sign,n) == ('-','4') and raw[pos:pos+4] == bytes(4)
        if kind == 'R_X86_64_PC32':
            assert sym.startswith('.data.rel.ro.') and addr == {0x38f:0x64a36e8,0x39e:0x64a37a8}[pos]
        else:
            assert kind == 'R_X86_64_GOTPCREL'
            assert (sym == 'release' and addr == 0x64df4a0) or (
                sym.endswith('13unwrap_failed') and addr == 0x64df830)
        normalized[pos:pos+4] = bytes(4)
    assert not refs and len(records) == 8
    for b in (target,raw):
        decoded = decode(0,b)
        for k,i in decoded.items():
            if i.group(base['cs'].CS_GRP_JUMP):
                assert i.operands[0].imm in decoded
    diffs = [k for k,v in enumerate(raw) if target[k] != v]
    residual = [k for k,v in enumerate(raw) if normalized[k] != v]
    print('raw differences',len(diffs),diffs,'outside RELA',len(residual),residual)
    delta = 4 if a == small else 0
    assert len(diffs) == 87 and len(residual) == 55
    assert all(0x5f <= k < 0x8a or 0x250-delta <= k < 0x253-delta or
               0x260 <= k < 0x2bd for k in residual)
    leaf = 0x400 if a == small else 0x488
    for h in range(34):
        expected = ([0x10000*(j+1)+leaf+(32 if j == 0 else 0) for j in range(h)],
                    {0x100:0x10000,0x108:h,0x110:3,0x208:(h+1)*0x10000,
                     0x210:0,0x218:0 if h else 4})
        for b in (target,raw):
            assert descent(b,0x50,h) == expected
    print('descent reads and six stores agree for heights 0..33')


if __name__ == '__main__':
    print(sha(base['data']),base['cs'].__version__,base['rels'])
    print(run('rustc','-Vv').strip())
    src = (here/'layout.rs').read_text(encoding="utf-8")
    print('layout',sha(src.encode()))
    built, lsda = build(src)
    assert (built,lsda) == build(src)
    alt,_ = build(src,False)
    for a,offset,dest in [(nested,0x97,large),(nested,0x137,small),(fallback,0x97,small)]:
        r, = (r for r in built[a][2] if int(r[0],16) == offset)
        i = decode(a,body(a))[offset-1]
        assert i.mnemonic == 'call' and i.operands[0].imm == dest
        assert r[2] == 'R_X86_64_PLT32' and r[4:] == [built[dest][0],'-','4']
        print(hex(i.address),i.bytes.hex(),hex(dest),r)
    for a in (large,small):
        base['dump'](a)
        print('default extent',len(alt[a][1]),sha(alt[a][1]))
        assert len(alt[a][1]) == 922
        check(a,body(a),built)
        for k,h in [(0x66,1),(0x2b0,0)]:
            mutated = bytearray(body(a))
            mutated[k] ^= 1
            assert descent(mutated,0x50,h) != descent(body(a),0x50,h)
            print('rejected descent mutation',hex(k),h)
        import contextlib
        import io
        mutated = bytearray(body(a))
        mutated[0x388] ^= 1
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                check(a,mutated,built)
        except AssertionError:
            print('rejected changed release reference at +0x388')
        else:
            raise AssertionError('changed GOT slot')
