"""RE-001 static field transfers for ascending bulk append. No native execution."""
from pathlib import Path
from runpy import run_path
from capstone import CS_OP_REG, CS_OP_IMM

here = Path(__file__).resolve().parent
lib = run_path(str(here.parent/'i11358-referrer-storage/replay.py'))
ins, show, frame = (lib[k] for k in ('ins','show','frame'))
print(lib['digest'], lib['cs'].__version__)
frame(0x1104d90)
frame(0x10a9ed0)
if not (lib['destination'](ins[0x23b5ae5]) == 0x1cde9f0):
    raise AssertionError()
if not (lib['slots'][0x64df480] == 0x6355830):
    raise AssertionError()
for va in (0x1cdef0c,0x1cdef61,0x1cdef95):
    if not (lib["destination"](ins[va]) == 0x6355830):
        raise AssertionError()
    print(hex(va), "via 64df480 -> 6355830")
BASE, SP = 0x20000000, 0x1000


def operand(i, o):
    if o.type == CS_OP_REG:
        name = i.reg_name(o.reg)
        if name in ('ax','cx','dx','bx'):
            return 'r'+name
        return 'r'+name[1:] if name.startswith('e') else name.rstrip('dw')
    if o.type == CS_OP_IMM:
        return o.imm
    m = o.mem
    return i.reg_name(m.base), i.reg_name(m.index), m.scale, m.disp


def decode(i):
    return (i.mnemonic, [operand(i,o) for o in i.operands],
            i.operands[0].size if i.operands else 0, i.address+i.size)


code = {a:decode(i) for a,i in ins.items() if 0x1cdee2d <= a < 0x1cdf54e}


class Tree:
    def __init__(self):
        self.mem = bytearray(8192)
        self.nodes = {}
        self.cursor = self.allocate(848)
        self.put(BASE, self.cursor)
        self.put(BASE+SP+24, BASE)
        self.put(BASE+SP+40, BASE+16)

    def allocate(self, size):
        if not (size in (848,944)):
            raise AssertionError()
        ptr = BASE+len(self.mem)
        self.nodes[ptr] = size
        self.mem.extend(bytes(1024))
        return ptr

    def get(self, ptr, size=8):
        return int.from_bytes(self.mem[ptr-BASE:ptr-BASE+size], 'little')

    def put(self, ptr, x, size=8):
        p = ptr-BASE
        if not (0 <= p <= len(self.mem)-size):
            raise AssertionError()
        self.mem[p:p+size] = x.to_bytes(size, 'little')

    def call(self, slot, reg):
        if not (slot == 0x64df480):
            raise AssertionError()
        reg['rax'] = self.allocate(reg['rdi'])

    def flow(self, pc, stop, reg, program):
        reg.update(rsp=BASE+SP)
        reg[None] = 0

        def address(arg):
            b, j, scale, d = arg
            return reg[b]+reg[j]*scale+d

        def read(arg):
            if isinstance(arg, int):
                return arg
            if isinstance(arg, str):
                return reg[arg]
            return self.get(address(arg), 2 if op == 'movzx' else width)

        for _ in range(1500):
            if pc == stop:
                return reg
            op, args, width, pc = program[pc]
            reg['rip'] = pc
            if op == 'nop':
                continue
            a = args[0]
            if op.startswith('j'):
                if op == 'jmp' or dict(je=z, jne=not z, jae=not lt, ja=not (lt or z))[op]:
                    pc = a
                continue
            if op == 'call':
                self.call(address(a), reg)
                continue
            if op.startswith('mov'):
                v = read(args[1])
            elif op == 'lea':
                v = address(args[1])
            elif op == 'imul':
                v = read(args[1])*read(args[2])
            elif op == 'xor':
                if not (a == args[1]):
                    raise AssertionError()
                v, z, lt = 0, True, False
            else:
                x = read(a)
                y = read(args[1]) if len(args)>1 else 1
                lt = x < y
                v = {'test':x&y,'and':x&y,'cmp':x-y,'sub':x-y,'dec':x-1,
                     'inc':x+1,'add':x+y,'shl':x << (y&63)}[op]
                z = v == 0
                if op in ('test','cmp'):
                    continue
            if isinstance(a, str):
                reg[a] = v
            else:
                self.put(address(a), v, width)
        raise AssertionError('no exit')

    def append(self, n, program=code):
        k,v = row(n)
        self.put(BASE+SP+0x160,k,20)
        self.put(BASE+SP+0xc0,v>>64,48)
        out = self.flow(0x1cdee2d,0x1cdeb58,dict(r15=self.cursor,rsi=v%(1<<64)),program)
        self.cursor = out['r15']

    def check(self, count, repaired=False):
        visited = set()
        rows = []
        leaves = []

        def visit(p, h, parent, index, last):
            if not (p not in visited and self.nodes[p] == (944 if h else 848)):
                raise AssertionError()
            visited.add(p)
            if not (self.get(p) == parent and (not parent or self.get(p+844,2) == index)):
                raise AssertionError()
            length = self.get(p+846,2)
            if not (length <= 11):
                raise AssertionError()
            if repaired:
                if not (length >= (5 if parent else 1)):
                    raise AssertionError()
            elif not last:
                if not (length == 11):
                    raise AssertionError()
            if not h:
                leaves.append(p)
            for j in range(length+1):
                if h:
                    visit(self.get(p+848+8*j),h-1,p,j,last and j==length)
                if j < length:
                    rows.append((self.get(p+624+20*j,20), self.get(p+8+56*j,56)))

        visit(self.get(BASE), self.get(BASE+8),0,0,True)
        if not (visited == self.nodes.keys() and leaves[-1] == self.cursor):
            raise AssertionError()
        if not (self.get(BASE+16) == count and rows == [row(i) for i in range(count)]):
            raise AssertionError()
        print(count, self.get(BASE+8), len(visited), len(leaves), self.get(self.cursor+846,2))


def row(n):
    # Distinct 32-bit lanes across both fields, opaque to the append path.
    return tuple(sum((32*n+j+1) << (32*j) for j in range(size)) for size in (5,14))


def reject(verify, mutations):
    for a, pos, delta in mutations:
        raw = bytearray(ins[a].bytes)
        raw[pos] ^= delta
        i, = lib['md'].disasm(raw,a)
        if not (i.size == ins[a].size):
            raise AssertionError()
        try:
            verify(code | {a:decode(i)})
        except (AssertionError,KeyError):
            print('rejected',hex(a),raw.hex(),i.mnemonic,i.op_str)
        else:
            raise AssertionError(hex(a))


if __name__ == '__main__':
    show(0x23b5ad6,0x23b5afb)
    show(0x1cdee2d,0x1cdf0e1+5)
    show(0x1cdf1a0,0x1cdf1ad)
    print('rows height nodes leaves last-length')
    tree = Tree()
    for n in range(1729):
        tree.append(n)
        if n < 13 or n+1 in (23,24,64,65,143,144,145,155,156,287,288,1727,1728,1729):
            tree.check(n+1)

    def verify(program):
        t = Tree()
        for n in range(144):
            t.append(n,program)
        t.check(144)

    reject(verify, [(0x1cdee35,-1,1),(0x1cdee95,-1,8),(0x1cdef44,-2,1),
                    (0x1cdefbf,-2,1),(0x1cdf080,-4,8),(0x1cdf08f,-4,2),
                    (0x1cdf04b,-1,8),(0x1cdef07,1,0x10)])
