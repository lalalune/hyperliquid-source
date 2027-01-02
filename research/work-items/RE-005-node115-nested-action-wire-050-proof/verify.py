"""MIT. Static byte provenance over successful TWAP cancel paths. No native execution."""
from collections import Counter
from hashlib import sha256
from itertools import product
from pathlib import Path
from struct import unpack_from
import tomllib

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError('assertions required')
CC, UPDATE, FINAL, PERM = 0x36aa9a0, 0x5cda910, 0x5cdad40, 0x5cda380
RESERVE, PUSH, REALLOC = 0x43bd910, 0x141e080, 0x635a7a0
starts = {CC, UPDATE, FINAL, PERM, RESERVE, PUSH, 0x43bd550, 0x141e0e0}
root = Path('src/node115-twap-cancel-signing-input')
child = root / 'permutation-adapter'
dep = tomllib.loads((root/'Cargo.toml').read_text())['dependencies']['permutation']
manifest = tomllib.loads((child/'Cargo.toml').read_text())
assert root/dep['path'] == child and dep['package'] == manifest['package']['name']
assert (child/manifest['lib']['path']).resolve() == Path('src/node115-sponge-permutation/lib.rs').resolve()
assert 'permutation::permute(&mut lanes);' in (root/'src/lib.rs').read_text()
print(dep['package'], manifest['lib']['path'], cs.__version__)
path = Path('artifacts/node/115/hl-node')
raw = path.open('rb')
h = sha256()
for chunk in iter(lambda: raw.read(1048576), b''):
    h.update(chunk)
digest = h.hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('node115', digest)
elf = ELFFile(path.open('rb'))
slots = {}
for rel in elf.get_section_by_name('.rela.dyn').iter_relocations():
    if rel['r_info_type'] == 8:
        slots[rel['r_offset']] = rel['r_addend']
    elif rel['r_info_type'] == 6:
        slots[rel['r_offset']] = elf.get_section_by_name('.dynsym').get_symbol(rel['r_info_sym']).name

decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True
code, owner = {}, {}
for line in Path('work/index/node-115-fde.tsv').open():
    if not line.startswith('0x'):
        continue
    fields = line.split()
    start = int(fields[0], 16)
    if start not in starts:
        continue
    end, fde = int(fields[1], 16), int(fields[4], 16)
    raw.seek(fde)
    length, back, delta, size = unpack_from('<IIiI', raw.read(16))
    assert length >= 12 and fde+4-back == int(fields[5], 16)
    assert fde+8+delta == start and start+size == end
    offset = next(elf.address_offsets(start))
    raw.seek(offset)
    body = raw.read(size)
    pos = start
    for ins in decoder.disasm(body, start):
        assert ins.address == pos
        code[pos], owner[pos] = ins, start
        pos += ins.size
    assert pos == end
    print(f'FDE {fde:x} {start:x}..{end:x}', sha256(body).hexdigest())
assert set(owner.values()) == starts

aliases = dict(eax='rax', ebx='rbx', ecx='rcx', edx='rdx', edi='rdi', esi='rsi', ebp='rbp',
               al='rax', cl='rcx', r15b='r15', r8b='r8')
aliases.update({f'r{i}d':f'r{i}' for i in range(8,16)})

def operand(ins, op):
    def reg(idx):
        name = ins.reg_name(idx)
        return aliases.get(name, name)
    if op.type == cs.CS_OP_REG:
        return reg(op.reg)
    if op.type == cs.CS_OP_IMM:
        return op.imm
    m = op.mem
    return (reg(m.base), reg(m.index), m.scale, m.disp)

def decode(ins):
    return (ins.mnemonic, ins.address+ins.size,
            [(operand(ins, o), o.size) for o in ins.operands])

ir = {a:decode(i) for a,i in code.items() if owner[a] != PERM}
edges = set()
visited = set()

def le(n, width=8):
    if isinstance(width, bool) or width <= 0:
        raise ValueError("le width must be positive: %r" % (width,))
    return tuple((n % (1 << (8*width))).to_bytes(width, 'little'))

def number(v):
    return int.from_bytes(bytes(v), 'little')

def labels(name, n):
    return tuple(f'{name}{i}' for i in range(n))

class Flow:
    # A byte is a constant, a unique origin, or unknown. Only constants
    # may influence control, length and address computations.
    def __init__(self, n, spare, vault, expiry):
        self.n, self.cap = n, n+spare
        self.buf = 0x20000
        self.mem = {}
        self.reg = dict(rsp=le(0x10228), rcx=le(0x30000), rdi=le(0x40000),
                        rsi=le(0x50000), rdx=le(3))
        self.moves = []
        self.perms = 0
        prefix = labels('map', n)
        self.put(self.buf, prefix)
        self.writer = le(self.cap)+le(self.buf)+le(n)
        nonce, exp, addr = labels('N',8), labels('E',8), labels('V',20)
        self.put(0x30000, le(expiry,4)+(None,)*4+exp+nonce+(vault,)+addr)
        self.expected = prefix+nonce[::-1]+(vault,)+(addr if vault else ())
        if expiry:
            self.expected += (0,)+exp[::-1]

    def put(self, a, v):
        if 0x20000 <= a < 0x30000:
            assert self.buf <= a and a+len(v) <= self.buf+self.cap, 'invalid buffer write'
        self.mem.update(enumerate(v,a))

    def get(self, a, n):
        return tuple(self.mem.get(k) for k in range(a,a+n))

    def val(self, r):
        return number(self.reg[r]) if r else 0

    def address(self, m):
        base, index, scale, disp = m
        return self.val(base)+self.val(index)*scale+disp

    def read(self, arg):
        x,w = arg
        if isinstance(x,int):
            return le(x,w)
        if isinstance(x,str):
            return self.reg[x][:w]
        return self.get(self.address(x),w)

    def write(self, arg, v):
        x,w = arg
        assert len(v)==w
        if isinstance(x,str):
            if w == 1:
                v += self.reg.get(x,(None,)*8)[1:]
            elif w == 4:
                v += le(0,4)
            self.reg[x] = v
        else:
            self.put(self.address(x),v)

    def call(self, pc, target):
        d = self.val('rdi')
        if target in (REALLOC, 'memcpy', UPDATE):
            s = self.val('rsi')
        result = None
        if target == 0x36b1600:
            assert d == 0x10120 and self.val('rsi') == 0x50000
            writer = self.val('rdx')
            assert self.get(writer,12) == le(0x10040)+le(0x1000400,4)
            self.put(0x10040,self.writer)
            self.put(d,le(0x8000000000000004))
        elif target == REALLOC:
            live = number(self.get(0x10010,8))
            assert d == self.buf and self.n <= live <= self.cap
            assert s == 2*self.cap
            self.moves.append((live-self.n,self.cap,s))
            data = self.get(d,live)
            for k in range(d,d+self.cap):
                self.mem.pop(k,None)
            self.buf += 0x1000
            self.cap = s
            self.put(self.buf,data)
            result = self.buf
        elif target == 'memcpy':
            count = self.val('rdx')
            assert abs(d-s)>=count
            self.put(d,self.get(s,count))
        elif target == PERM:
            n = len(self.expected)
            assert self.get(d,200) == self.expected+(1,)+(0,)*(134-n)+(128,)+(0,)*64, 'lane input'
            assert self.get(d+218,6) == (None,)*6
            self.perms += 1
            self.put(d,labels('out',200))
        else:
            if target == UPDATE:
                assert s == self.buf and self.val('rdx') == len(self.expected), 'update input'
            top = self.val('rsp')
            self.reg['rsp'] = le(top-8)
            self.walk(target)
            assert self.val('rsp') == top-8
            self.reg['rsp'] = le(top)
        for r in 'rax rcx rdx rsi rdi r8 r9 r10 r11 xmm0 xmm1 xmm2'.split():
            self.reg.pop(r,None)
        if result is not None:
            self.reg['rax'] = le(result)

    def walk(self, pc):
        home = owner[pc]
        flags = {}
        for _ in range(400):
            if pc == 0x36aac0b:
                assert self.perms == 1 and self.get(0x10120,32)==labels('out',32), 'digest spill'
                return
            assert owner[pc]==home
            visited.add(pc)
            op,nxt,args = ir[pc]
            if args:
                dst,w = args[0]
            if len(args)==2:
                src = args[1][0]
            def write(v):
                self.write(args[0],v)
            def compare(a,b):
                return dict(e=a==b, ne=a!=b, b=a<b, be=a<=b, a=a>b, ae=a>=b)
            if op == 'ret':
                return
            elif op == 'call':
                if not isinstance(dst,int):
                    assert dst[:2] == ('rip',None)
                t = dst if isinstance(dst,int) else slots[nxt+dst[3]]
                edges.add((pc,t))
                self.call(pc,t)
                flags = {}
            elif op.startswith('j'):
                if op=='jmp' or flags[op[1:]]:
                    nxt = dst
            elif op == 'push':
                self.reg['rsp'] = le(self.val('rsp')-8)
                self.put(self.val('rsp'),self.reg.get(dst,(None,)*8))
            elif op == 'pop':
                self.reg[dst] = self.get(self.val('rsp'),8)
                self.reg['rsp'] = le(self.val('rsp')+8)
            elif op in ('mov','movabs','movups','movaps','movzx'):
                v = self.read(args[1])
                write(v+le(0,w-len(v)))
            elif op == 'lea':
                write(le(self.address(src),w))
            elif op == 'bswap':
                write(self.read(args[0])[::-1])
            elif op in ('xor','xorps'):
                if dst==src:
                    v = le(0,w)
                else:
                    def xor(a,b):
                        if a==0:
                            return b
                        if b==0:
                            return a
                        return a^b
                    v = tuple(map(xor,self.read(args[0]),self.read(args[1])))
                write(v)
                if op=='xor':
                    flags = compare(0,0) if dst==src else {}
            elif op in ('cmp','test','add','sub','inc','dec','and','or'):
                a = number(self.read(args[0]))
                b = number(self.read(args[1])) if len(args)>1 else 1
                if op=='cmp':
                    flags = compare(a,b)
                elif op=='test':
                    flags = compare(a&b,0)
                    flags['s'] = bool((a&b)>>(8*w-1))
                else:
                    x = {'add':a+b,'sub':a-b,'inc':a+1,'dec':a-1,'and':a&b,'or':a|b}[op]
                    write(le(x,w))
                    flags = compare(number(le(x,w)),0)
                    flags['b'] = not 0 <= x < 1<<(8*w)
            elif op=='mul':
                x = self.val('rax')*number(self.read(args[0]))
                self.reg.update(rax=le(x),rdx=le(x>>64))
                flags = dict(o=x>>64 != 0)
            elif op.startswith('set'):
                write(le(flags[op[3:]],1))
            elif op.startswith('cmov'):
                if flags[op[4:]]:
                    write(self.read(args[1]))
            elif not (op=='nop' or op=='xchg' and dst==src):
                raise AssertionError(hex(pc)+' '+op)
            pc = nxt
        raise AssertionError('unbounded path')

def check(n, spare, v, e):
    flow = Flow(n,spare,v,e)
    flow.walk(CC)
    return flow.moves

widths = list(product((1,2,3,5),(1,2,3,5,9)))
sizes = sorted({21+a+t for a,t in widths})
corpus = Counter()
for line in (root/'tests/oracle/corpus.tsv').read_text().splitlines():
    if not line.startswith('#'):
        f = line.split('\t')
        corpus[len(bytes.fromhex(f[7]))-9-20*(f[4]!='-')-9*(f[5]!='-')] += 1
assert sorted(corpus)==sizes
print('corpus length cross-check',sorted(corpus.items()))
counts = Counter()
paths = Counter()
for n,spare,v,e in product(sizes,range(39),range(2),range(2)):
    moves = check(n,spare,v,e)
    counts[len(moves)] += 1
    paths[tuple(m[0] for m in moves)] += 1
    if len(moves)==2 and n==23 and spare==0:
        print('two moves',n,spare,v,e,moves)
print('prefixes',sizes,'cases',sum(counts.values()),'moves',dict(sorted(counts.items())))
print('growth offsets',sorted(paths.items()))
print('visited',len(visited))
for a,t in sorted(edges):
    print(f'{a:x}',code[a].bytes.hex(),hex(t) if isinstance(t,int) else t)
assert {a for a,t in edges if t in (RESERVE,PUSH)} == {
    0x36aaca7,0x36aacd0,0x36aacf5,0x36aaa62,0x36aaabf,0x36aaae8}
assert counts == {0:682,1:966,2:68}

# Corrupt data, keeping ELF, expected origins and CFG untouched.
class DamagedCopy(Flow):
    def call(self,pc,target):
        super().call(pc,target)
        if target == REALLOC and len(self.moves)==2:
            self.put(self.buf+self.moves[-1][0]+self.n-1,('lost',))

for name,cls in [('second move last byte',DamagedCopy),('truncated vault tail',Flow)]:
    case = cls(23,0,1,1)
    if cls is Flow:
        del case.mem[0x30000+44]
    try:
        case.walk(CC)
    except AssertionError as error:
        assert str(error)=='lane input' and len(case.moves)==2
        print('rejected',name,'at',error,case.moves)
    else:
        raise AssertionError(name)

for pc in (0x36aaa38,0x36aaa68,0x36aaa87,0x36aaac5,0x36aaaee,0x36aab0f,
           0x36aab2e,0x36aabb7,0x36aabba,0x141e091,0x141e0bd,0x43bd932,
           0x43bd939,0x43bd97f,0x5cdade7,0x5cdae0a,0x5cdae0f):
    assert pc in visited
    i = code[pc]
    print(f'{pc:x}',i.bytes.hex(),i.mnemonic,i.op_str)
