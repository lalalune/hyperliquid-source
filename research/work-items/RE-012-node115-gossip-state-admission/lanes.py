"""Byte provenance for the successful greeting projections, without running the ELF.

Every nonzero octet is a unique source byte, zero is outside the slice.
Memory aliases and helper returns are explicit at region boundaries.
"""
from capstone import CS_OP_REG, CS_OP_MEM, CS_OP_IMM
from byte_progress import require

FIRST, LAST = bytes(range(1,33)), bytes(range(33,65))
LEFT, RIGHT = bytes(range(65,89)), bytes(range(89,113))
BLOB, HEIGHT = bytes(range(113,137)), bytes(range(137,145))
STACK, OUT, INPUT = 'rsp','rbx','rcx'


def full(r):
    if r.startswith('xmm'):
        return r
    if r[0]=='r' and r[1].isdigit():
        return r.rstrip('dwb')
    for c in 'abcd':
        if r in (c+'l',c+'x','e'+c+'x','r'+c+'x'):
            return 'r'+c+'x'
    if r[-1]=='l':
        r=r[:-1]
    return 'r'+r[-2:]


class Lanes:
    def __init__(self,span):
        self.span=span
        self.reg={}
        self.mem={}
        self.alias={}
        self.index={}

    def put(self,base,off,data):
        for i,x in enumerate(data):
            self.mem[base,off+i]=x

    def get(self,base,off,n):
        return bytes(self.mem.get((base,i),0) for i in range(off,off+n))

    def expect(self,base,off,data):
        actual=self.get(base,off,len(data))
        require(actual==data, f'{base}+{off:x} {actual.hex()} vs {data.hex()}')

    def run(self,lo,hi):
        for op in self.span(lo,hi):
            a,b=op.operands
            def addr(o):
                m=o.mem
                index=self.index[op.reg_name(m.index)]*m.scale if m.index else 0
                r=op.reg_name(m.base)
                reg,delta=self.alias.get(r,(r,0))
                return reg,m.disp+delta+index
            def get(o):
                if o.type==CS_OP_MEM:
                    return self.get(*addr(o),o.size)
                require(o.type==CS_OP_REG,hex(op.address))
                return self.reg.get(full(op.reg_name(o.reg)),b'')[:o.size].ljust(o.size,b'\0')
            if op.mnemonic in ('mov','movzx','movdqu','movdqa','movups','movaps','movupd','movapd'):
                data=get(b).ljust(a.size,b'\0')
            elif op.mnemonic=='or':
                x,y=get(a),get(b)
                require(not any(i and j for i,j in zip(x,y)), 'non-disjoint byte OR')
                data=bytes(i|j for i,j in zip(x,y))
            elif op.mnemonic in ('shl','shr'):
                require(b.type==CS_OP_IMM and b.imm%8==0,'unaligned')
                k=b.imm//8
                data=(bytes(k)+get(a))[:a.size] if op.mnemonic=='shl' else (get(a)+bytes(k))[k:]
            else:
                raise ValueError(hex(op.address))
            require(len(data)==a.size, 'operand width')
            if a.type==CS_OP_MEM:
                self.put(*addr(a),data)
            else:
                self.reg[full(op.reg_name(a.reg))]=data


def inner(span,kind):
    t=Lanes(span)
    if kind==0:
        t.put(INPUT,0,FIRST)
        t.run(0x2ce216e,0x2ce21c9)
        t.put(STACK,0x958,LEFT)
        t.run(0x2ce21f7,0x2ce2257)
        t.put(STACK,0x958,RIGHT)
        t.run(0x2ce2293,0x2ce22c0)
        t.run(0x2ce22cb,0x2ce22cb)
        t.run(0x2ce27ef,0x2ce2900)
        t.put(STACK,0x951,LAST)
        t.run(0x2ce2968,0x2ce29c8)
        t.expect(OUT,8,LEFT+RIGHT+FIRST+LAST)
    else:
        # The map helper returns two transformed maps and the first hash.
        # Map normalization is outside the byte projection.
        t.put(STACK,9,FIRST)
        t.run(0x2739332,0x2739344)
        t.run(0x27394b9,0x2739521)
        t.expect(OUT,0x40,FIRST)
        pair=t.get(OUT,0,0x60)
        t=Lanes(span)
        t.put(STACK,0x950,pair)
        t.run(0x2ce1f2f,0x2ce1f2f)
        t.run(0x2ce1f3b,0x2ce1f53)
        t.run(0x2ce1ffd,0x2ce205d)
        t.put(INPUT,0,LAST)
        t.run(0x2ce23fa,0x2ce24b6)
        t.expect(OUT,0x40,FIRST+LAST)
    return t.get(OUT,0,128)


def transfer(t,pc,size_pc,src,dst):
    # The pointers can include an earlier callee-saved register definition.
    # Each tuple is (address of the defining LEA, register base, displacement).
    op=t.span(pc,pc)[0]
    require(op.mnemonic=='call' and t.span(size_pc,size_pc)[0].operands[-1].type==CS_OP_IMM,'copy')
    size=t.span(size_pc,size_pc)[0].operands[-1].imm
    def address(definition):
        a,base,off=definition
        op=t.span(a,a)[0]
        require(op.mnemonic=='lea' and op.reg_name(op.operands[1].mem.base)==base and
                not op.operands[1].mem.index and op.disp==off,f'copy endpoint {a:#x}')
        return base,off
    t.put(*address(dst),t.get(*address(src),size))


def request(span):
    t=Lanes(span)
    t.put(OUT,0x54,b'AG')
    t.run(0x2ad7c9c,0x2ad7ca0)
    t.run(0x2ad7ce5,0x2ad7ce8)
    t.run(0x2ad7d53,0x2ad7d59)
    transfer(t,0x2ad7d9e,0x2ad7d96,(0x2ad7d88,OUT,0x98),(0x2ad7d8f,OUT,0x580))
    transfer(t,0x2ad7dfa,0x2ad7ded,(0x2ad7d8f,OUT,0x580),(0x2ad7de5,STACK,0x12f0))
    transfer(t,0x2ad7f46,0x2ad7f41,(0x2ad7f32,STACK,0x12f0),(0x2ad7f2a,STACK,0x3c0))
    transfer(t,0x2ad7fd5,0x2ad7fd0,(0x2ad7fc8,STACK,0x350),(0x2ad7fc1,OUT,0xa80))
    t.expect(OUT,0xa80+0x1ef,b'AG')
    t.run(0x2ad83e5,0x2ad83e9)
    t.run(0x2ad8460,0x2ad8460)
    require(t.reg['r12'][0]==ord('A'),'decision input')
    field=t.get(OUT,0xa80,0x550)
    t=Lanes(span)
    t.put(OUT,0,field)
    t.run(0x2b67ee6,0x2b67eed)
    t.run(0x2b67f00,0x2b67f07)
    t.expect(OUT,0x1e8,b'AG\0')
    require(span(0x2ad7d4a,0x2ad7d4a)[0].op_str=='word ptr [rbx + 0x215], 0','live id')


def reply(span,kind):
    h=inner(span,kind)
    t=Lanes(span)
    t.put(STACK,8,BLOB)
    t.run(0x2ceaf67,0x2ceaf71)
    t.put(STACK,8,HEIGHT)
    t.run(0x2ceaf8d,0x2ceaf8d)
    t.put(STACK,0,h)
    t.run(0x2ceafa7,0x2ceafa7)
    t.run(0x2ceafaf,0x2ceafc1)
    t.run(0x2ceb209,0x2ceb26c)
    expected=BLOB+h+HEIGHT
    t.expect(OUT,0,expected)

    t=Lanes(span)
    t.put(STACK,0xf8,expected)
    t.run(0x26feb5b,0x26feb5b)
    t.run(0x26feb6d,0x26feb82)
    t.run(0x26febb5,0x26fec4f)
    t.alias['rax']=(STACK,0x1c0)
    t.run(0x26fec6a,0x26fecd0)
    t.run(0x26fece0,0x26fed77)
    t.expect(STACK,0xf8,expected)

    t=Lanes(span)
    t.put(STACK,0x110,expected)
    t.run(0x2b688b9,0x2b688b9)
    t.run(0x2b68901,0x2b68901)
    transfer(t,0x2b6891e,0x2b68919,(0x2b68909,STACK,0x120),(0x2b68911,STACK,0x80))
    transfer(t,0x2b68956,0x2b6894e,(0x2b6893f,STACK,0x80),(0x2b68937,STACK,0x1b0))
    transfer(t,0x2b68970,0x2b68968,(0x2b68937,STACK,0x1b0),(0x2b68960,STACK,0x240))
    t.run(0x2b68c27,0x2b68c2f)
    transfer(t,0x2b68c4c,0x2b68c47,(0x2b68c3f,STACK,0x240),(0x2b68c37,STACK,0x120))
    transfer(t,0x2b68dd1,0x2b68dcc,(0x2b68dc4,STACK,0x110),(0x2b68dbc,STACK,0x368))
    t.expect(STACK,0x368,expected)

    t=Lanes(span)
    t.put(STACK,0xd78,expected)
    t.run(0x2ad8013,0x2ad8013)
    transfer(t,0x2ad8037,0x2ad8032,(0x2ad801b,STACK,0xd80),(0x2ad8023,STACK,0xa50))
    transfer(t,0x2ad8156,0x2ad8151,(0x2ad8149,STACK,0xa50),(0x2ad8141,STACK,0x2b0))
    transfer(t,0x2ad8190,0x2ad8188,(0x2ad8180,STACK,0x2b0),(0x2ad8178,STACK,0x100))
    transfer(t,0x2ad81cc,0x2ad81c4,(0x2ad8178,STACK,0x100),(0x2ad81bc,STACK,0x1258))
    transfer(t,0x2ad83b6,0x2ad83b1,(0x2ad83a9,STACK,0x1258),(0x2ad83a1,STACK,0x918))
    t.run(0x2ad83d1,0x2ad83d1)
    transfer(t,0x2ad840b,0x2ad8406,(0x2ad83fe,STACK,0x910),(0x2ad83f6,STACK,0x3e8))
    transfer(t,0x2ad8446,0x2ad8436,(0x2ad843e,STACK,0x350),(0x2ad842e,STACK,0xd78))
    transfer(t,0x2ad8456,0x2ad8449,(0x2ad842e,STACK,0xd78),(0x2ad7d06,OUT,0x88))
    transfer(t,0x2ad84cb,0x2ad84c3,(0x2ad84b5,OUT,0x120),(0x2ad84ae,OUT,0x1c8))
    t.expect(OUT,0x1c8,expected)
    t.alias['r14']=(OUT,0x120)
    t.run(0x2ad8528,0x2ad85c2)
    t.run(0x2ad85fc,0x2ad85fc)
    transfer(t,0x2ad8601,0x2ad85f4,(0x2ad85d1,STACK,0x350),(0x2ad85ec,STACK,0x12f0))
    transfer(t,0x2ad861d,0x2ad860b,(0x2ad8615,STACK,0x12f0),(0x2ad8604,OUT,0x268))
    t.run(0x2ad8696,0x2ad8723)
    t.expect(OUT,0x448,BLOB+HEIGHT+h)
    if kind==0:
        t.run(0x2ad87c2,0x2ad87e4)
        t.expect(STACK,0x350,HEIGHT+FIRST)
        t.expect(OUT,0x470,LEFT+RIGHT)
        first,last=0x2ad886e,0x2ad8883
    else:
        t.run(0x2ad8af1,0x2ad8b07)
        t.expect(STACK,0x390,FIRST)
        t.reg['rdx']=t.reg['r14']
        t.alias['rcx']=(STACK,0x350)
        t.run(0x56471fe,0x5647214)
        t.expect(STACK,0,HEIGHT+FIRST)
        first,last=0x2ad8bde,0x2ad8cd6
    a=span(first,first)[0].disp
    b=span(0x2ad8493,0x2ad8493)[0].disp+span(last,last)[0].operands[1].imm
    t.expect(OUT,a,FIRST)
    t.expect(OUT,b,LAST)
    t.alias['r14']=(OUT,a)
    t.alias['rbp']=(OUT,span(0x2ad8493,0x2ad8493)[0].disp)
    t.index['rax']=span(last,last)[0].operands[1].imm
    t.run(0x2ad8ce0,0x2ad8d23)
    t.expect(STACK,0x220,FIRST+LAST)
    t.run(0x2ad8d2a,0x2ad8d72)
    t.run(0x2ad8d80,0x2ad8d88)
    t.expect(OUT,0x4e8,FIRST+LAST)
    t.expect(STACK,0x100,LAST)
    t.expect(STACK,0x350,BLOB[8:])
    t.expect(STACK,0x220,HEIGHT)
    return dict(hash_kind=kind,first=hex(a),last=hex(b),tagged_bytes=expected.hex())
