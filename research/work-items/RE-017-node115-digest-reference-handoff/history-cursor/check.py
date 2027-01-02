"""RE-009 history drain to nested iterator, static only."""
import contextlib
import io
import runpy
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

assert __debug__
here = Path(__file__).resolve().parent
with contextlib.redirect_stdout(io.StringIO()):
    lib = runpy.run_path(str(here.parent/'tree-exhaustion/check.py'))
prepare, decode, sha, run = (lib[k] for k in ('prepare','decode','sha','run'))
base = runpy.run_path(str(here.parent/'demotion-drain/check.py'))
body = base['body']
targets = (0x5252bc0,0x52546f0,0x51c0b00,0x51c0e20)
source = b''.join(f.read_bytes() for f in (
    here.parent/'history-iterators/layout.rs', here.parent/'tree-advance/layout.rs', here/'probe.rs'))
cmd = 'rustc --crate-type=staticlib --emit=obj -Copt-level=2 -Clto=thin -Coverflow-checks=yes -Csave-temps layout.rs'.split()


def build():
    with TemporaryDirectory(dir='work') as tmp:
        root = Path(tmp)
        (root/'layout.rs').write_bytes(source)
        subprocess.run(cmd,cwd=root,check=True)
        obj, = sorted(root.glob('*layout*-cgu.*.rcgu.o'))
        rel = run('readelf','-Wr',obj)
        def refs(name):
            block = rel.split("Relocation section '.rela"+name+"'")[1].split('\n\n')[0]
            return [l.split() for l in block.splitlines()[2:]]
        def symbol(name):
            row, = refs('.text.'+name)
            assert row[-2:]==['-','4']
            return row[4]
        owner = symbol('drain')
        guard, = [r[4] for r in refs(owner) if 'DropGuard' in r[4] and 'History' in r[4]]
        out = []
        for name in (owner,guard):
            run('objcopy','--dump-section',name+'='+str(root/'raw'),obj)
            raw = (root/'raw').read_bytes()
            rows = refs(name)
            for key,sites in [('forward',[0x1b,0x5b]),('advance',[0xe6])]:
                dest = symbol(key)
                assert 'dying_next' in dest
                assert [int(r[0],16)-1 for r in rows if r[4]==dest and
                        r[2]=='R_X86_64_PLT32' and r[-2:]==['-','4']]==sites
            assert any(int(r[0],16)==0x51 and 'VecDeque' in r[4] for r in rows)
            out.append((name,raw,rows))
        return out


TAG = 1<<63
SP, IT, NODE = 0x10000,0x20000,0x30000


def cursor(addr,code,guard,index,tag,root,height,count,seen):
    rows = prepare(addr,code)
    pc = 14 if addr else 16
    slot = NODE+96+72*index
    mem = {slot:tag}
    if tag==TAG:
        mem[slot+8] = root
        if root:
            mem[slot+16],mem[slot+24] = height,count
    indirect = guard and not addr
    if indirect:
        mem[IT-8] = IT
    r = {None:0,'rsp':SP,'rdi':IT-8 if indirect else IT}
    def ea(t):
        b,i,s,d = t
        return r[b]+r[i]*s+d
    def read(x):
        if isinstance(x,int):
            return x
        if isinstance(x,str):
            return r[x]
        if x[0]=='got':
            assert x[1]==0x64df4a0
            return 0x635de30
        return mem[ea(x)]
    for _ in range(75):
        seen.add(pc)
        op,args,nxt = rows[pc]
        x,y = (args+[None])[:2]
        if op=='call':
            if pc==(0x19 if addr else 0x1b):
                assert not addr or x==0x51e32b0
                assert r['rsi']==IT
                out = r['rdi']
                mem[out],mem[out+16] = NODE,index
                for reg in 'rax rcx rdx rdi rsi r8 r9 r10 r11'.split():
                    r.pop(reg,None)
            elif pc==(0xde if addr else 0x50):
                assert (not addr or x==0x585c6e0) and r['rdi']==slot
                return 'flat'
            else:
                assert pc==(0xa5 if addr else 0xe6)
                assert not addr or x==0x52505f0
                start = r['rdi' if addr else 'rsi']
                assert SP<=start<=SP+0x90-72
                return tuple(mem.get(start+k) for k in range(0,72,8))
        elif op in ('mov','lea','xor'):
            if op=='xor':
                assert x==y
                val = 0
            else:
                val = ea(y) if op=='lea' else read(y)
            if isinstance(x,str):
                r[x] = val
            else:
                assert SP<=ea(x)<SP+0x90
                mem[ea(x)] = val
        elif op=='add':
            r[x] += read(y)
        elif op=='test':
            zero = read(x)&read(y)==0
        elif op=='cmp':
            u,v = read(x),read(y)
            overflow = bool((u^v)&(u^(u-v))&TAG)
        elif op in ('jmp','je','jo','jno'):
            if op=='jmp' or (zero if op=='je' else overflow==(op=='jo')):
                nxt = x-addr
        else:
            assert op=='nop',op
        pc = nxt
    raise AssertionError('handoff not reached')


def compare(a,b,g):
    seen,results = set(),[]
    for j in range(11):
        for tag in (0,1,TAG-1,TAG,TAG+1):
            for p,h,n in [(0,0,0),(0x40000,0,0),(0x50000,0,11),(0x60000,1,12),
                          (0x70000,2,89),(0x80000,3,1000)] if tag==TAG else [(0,0,0)]:
                got = cursor(a,b,g,j,tag,p,h,n,seen)
                want = 'flat' if tag!=TAG else ((1,0,p,h) if p else (0,None,None,None))*2+(n,)
                assert got==want,(hex(a),got,want)
                results.append(got)
    return seen,results


if __name__=='__main__':
    print('RE-009 #115',sha(base['data']),base['cs'].__version__,run('rustc','-Vv').strip())
    print(' '.join(cmd),sha(source))
    built = build()
    assert built==build()
    cases = [(a,body(a),a<0x5200000) for a in targets]
    for g,(name,b,rows) in enumerate(built):
        print(name,b.hex(),rows)
        cases.append((0,b,g))
    for a,b,g in cases:
        seen,results = compare(a,b,g)
        print(hex(a),len(b),sha(b),len(results),sha(repr(results).encode()),results[:10])
        for k,i in decode(a,b).items():
            if k in seen:
                print(hex(a+k),i.bytes.hex(),i.mnemonic,i.op_str)
        for k in ([0xcb,0x54,0x67,0x75,0x90,0x9c] if a else
                  [v-5*g for v in [0x7b,0x8e,0x9b,0xb7,0xd6]]):
            bad = bytearray(b)
            bad[k] ^= 1
            try:
                compare(a,bad,g)
            except (KeyError,AssertionError) as e:
                print('rejected',hex(a+k),type(e).__name__)
            else:
                raise AssertionError(hex(a+k))
