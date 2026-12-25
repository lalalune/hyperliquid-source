"""Bounded #115 disassembly. No subject visitor inputs or text searches."""
from pathlib import Path
import struct
import capstone as cs
from capture import digest, elf, need

TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
OMIT = 0x37146b0


def rip(i):
    for op in i.operands:
        if op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP:
            return i.address+i.size+op.mem.disp


def dest(i):
    if i.operands[0].type == cs.CS_OP_IMM:
        return i.operands[0].imm
    return rip(i)


def text(i):
    return (i.mnemonic+' '+i.op_str).strip()


def arg(i):
    op = i.operands[-1]
    need(op.type == cs.CS_OP_IMM, ('expected immediate',hex(i.address)))
    return op.imm


def disp(i, which=-1):
    op = i.operands[which]
    need(op.type == cs.CS_OP_MEM, ('expected memory',hex(i.address)))
    return op.mem.disp


class View:
    def __init__(self):
        data = Path(elf.TARGET).read_bytes()
        need(digest(data) == elf.SHA256 == TARGET,'incorrect node')
        self.elf = e = elf.Image(data,elf.TARGET_NAMES)
        excluded = e.fdes.pop(OMIT)
        self.hi = excluded['end']
        off = e._offset('.text',OMIT)
        size = self.hi-OMIT
        e.data = data[:off]+bytes(size)+data[off+size:]
        self.decoder = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
        self.decoder.detail = True
        self.fns = {}
        self.program = {}
        self.body = {}
        self.reads = {}
        self.calls = {}
        self.slots = {}

    def instructions(self, p):
        if p not in self.program:
            need(p in self.elf.fdes, ('excluded or absent FDE',hex(p)))
            end = self.elf.fdes[p]['end']
            need(end <= OMIT or p >= self.hi, 'subject overlap')
            code = self.elf.body(p,end-p)
            lst = list(self.decoder.disasm(code,p))
            need(lst[-1].address+lst[-1].size == end, ('incomplete decode',hex(p)))
            self.fns[p] = dict(size=end-p,sha256=digest(code))
            self.body[p] = code
            self.program[p] = {i.address:i for i in lst}
        return self.program[p]

    def at(self,p,x):
        ins = self.instructions(p)
        need(x in ins, ('instruction boundary',hex(x)))
        return ins[x]

    def following(self,p,x,n):
        for _ in range(n):
            i = self.at(p,x)
            yield i
            x += i.size

    def check(self,p,x,expected):
        i = self.at(p,x)
        need(text(i) == expected, (hex(x),text(i),expected))

    def edge(self,p,x,to,op='call'):
        i = self.at(p,x)
        need(i.mnemonic == op and dest(i) == to, ('edge',hex(x),hex(to)))
        self.calls[x] = dict(root=hex(p),opcode=op,address=hex(to))

    def ptr(self,p):
        raw = self.elf.slots.get(p,'')
        need(raw.startswith('0x'), ('RELATIVE',hex(p)))
        self.slots[p] = raw
        return int(raw,16)

    def literal(self,p,n):
        need(0<n<=200, 'bounded literal')
        k = self.elf._offset('.rodata',p)
        b = self.elf.data[k:k+n]
        need(len(b) == n, 'truncated literal')
        return b

    def key(self,p,x,key):
        i = self.at(p,x)
        need(i.mnemonic == 'lea' and rip(i), ('key load',hex(x)))
        literal = rip(i)
        actual = self.literal(literal,len(key))
        need(actual == key.encode(), ('literal',hex(x),actual,key))
        self.reads[x] = dict(root=hex(p),address=hex(literal),value=key)
        return literal

    def table(self,base,n):
        return [base+x for x, in struct.iter_unpack('<i',self.literal(base,4*n))]

    def evidence(self):
        def ordered(data):
            return {hex(x):data[x] for x in sorted(data)}
        return {k:ordered(getattr(self,k)) for k in ('fns','calls','reads','slots')}
