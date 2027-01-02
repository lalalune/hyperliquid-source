"""Static byte provenance on three straight-line transfers and two predicates."""
from pathlib import Path
import runpy

base = Path(__file__).resolve().parents[1] / 'i11358-referrer-storage'
lib = runpy.run_path(str(base / 'replay.py'))
ins, md, cs = (lib[k] for k in ('ins','md','cs'))
print(lib['digest'],cs.__version__)
lib['frame'](0x10f64e8)
lib['frame'](0x11a3a5c)
if not (lib['destination'](ins[0x2daff9c]) == 0x23180c0):
    raise AssertionError()
lib['show'](0x2daff9c,0x2daffb2)
lib['show'](0x23180ce,0x2318424)
X = cs.x86


def block(start, stop, code):
    while start < stop:
        i = code[start]
        yield i
        start += i.size
    if not (start == stop):
        raise AssertionError()


def location(i, op, bases):
    m = op.mem
    if not (not m.segment):
        raise AssertionError()
    def reg(r):
        return bases[i.reg_name(r)] if r else 0
    return reg(m.base) + reg(m.index)*m.scale + m.disp


def predicate(a, b, bases, code):
    # Each SIMD lane carries a set of byte equalities required for all ones.
    regs = {}
    for i in block(a,b,code):
        dst, src = i.operands
        if i.mnemonic in ('movdqu','movd'):
            k = location(i,src,bases)
            regs[dst.reg] = list(range(k,k+src.size)) + [None]*(16-src.size)
        elif i.mnemonic == 'pcmpeqb':
            regs[dst.reg] = [set() if x == y else {tuple(sorted((x,y)))}
                             for x,y in zip(regs[dst.reg],regs[src.reg],strict=True)]
        elif i.mnemonic == 'pand':
            regs[dst.reg] = [x|y for x,y in zip(regs[dst.reg],regs[src.reg],strict=True)]
        elif i.mnemonic == 'pmovmskb':
            lanes = regs[src.reg]
            mask = dst.reg
        else:
            if not (i.mnemonic == 'cmp' and dst.reg == mask and src.imm == 65535):
                raise AssertionError()
    pairs = set.union(*lanes)
    stride = bases.get("rcx",80)
    if not (pairs == {(j,stride+j) for j in range(20)}):
        raise AssertionError()
    return [{(x,y-stride) for x,y in lane} for lane in lanes]


def transfer(a,b,bases,code,swap):
    # Separate symbolic rows by 160 except where the first pair is adjacent.
    source = bases.get('r12',80)
    mem = list(range(source+80))
    regs = {}
    for i in block(a,b,code):
        if not (i.mnemonic in ('movups','movdqu','mov')):
            raise AssertionError()
        dst, src = i.operands
        if not (src.size == dst.size):
            raise AssertionError()
        if src.type == X.X86_OP_MEM:
            k = location(i,src,bases)
            if not (0 <= k <= len(mem)-src.size):
                raise AssertionError()
            regs[dst.reg] = mem[k:k+src.size]
        else:
            k = location(i,dst,bases)
            if not (0 <= k <= len(mem)-src.size):
                raise AssertionError()
            mem[k:k+src.size] = regs[src.reg]
    if not (mem[:80] == list(range(source,source+80))):
        raise AssertionError()
    if not (mem[80:source] == list(range(80,source))):
        raise AssertionError()
    if not (mem[source:] == list(range(0 if swap else source,80 if swap else source+80))):
        raise AssertionError()
    return mem


def check(code, verbose=False):
    first = predicate(0x23180f0,0x2318118,{'rbx':80},code)
    later = predicate(0x23182ca,0x23182fc,{'r13':0,'rcx':160,'rdx':80},code)
    if not (first == later):
        raise AssertionError()
    for pc,branch,target in [(0x2318118,'je',0x231812b),(0x23182fc,'jne',0x2318260),
                             (0x23181a8,'jl',0x231824b),(0x231837e,'jl',0x231829f)]:
        if not (code[pc].mnemonic == branch and code[pc].operands[0].imm == target):
            raise AssertionError()
    if verbose:
        print('lane equalities', [sorted(x) for x in first])
    for a,b,bases,swap in [
            (0x2318135,0x231819d,{'rbx':80},True),
            (0x2318302,0x2318368,{'r12':160,'rax':80},True),
            (0x2318260,0x2318296,{'r12':160,'rax':0},False)]:
        mapping = transfer(a,b,bases,code,swap)
        if verbose:
            print(hex(a),'source byte per output byte',mapping)


check(ins,True)
for pc in (0x23180fd,0x23182dc,0x2318198,0x2318363,0x2318266):
    i = ins[pc]
    raw = bytearray(i.bytes)
    if not (i.disp_size):
        raise AssertionError()
    raw[i.disp_offset] -= 1
    try:
        check(ins | {pc:next(md.disasm(bytes(raw),pc))})
    except AssertionError:
        print(f'rejected {pc:x} {raw.hex()}')
    else:
        raise AssertionError(pc)

for f in (0x1110710,0x102d9c8):
    lib['frame'](f)
for start,stop in [(0x23181a1,0x231824b),(0x231837b,0x231840d)]:
    targets = []
    for i in block(start,stop,ins):
        if i.mnemonic == 'call':
            d = lib['destination'](i)
            targets.append(d)
            print(f'{i.address:x} -> {d:x}')
    if not (targets == [0x635de30,0x2474870,0x635de30,0x635de30]):
        raise AssertionError()
