"""Interpret the retained-batch verifier on the authorized static image."""
import struct
from rows import HERE, ADDRESS, sig, hash32
from staking_listed_set115 import (
    SetRun, load_image, SHA256, HEAP_BASE, RAX, RDI, RSI, RDX, RCX, R8, R9,
)
RESULT=HEAP_BASE+0x100
IN=HEAP_BASE+0x200
CONTEXT=HEAP_BASE+0x300
STAKES=HEAP_BASE+0x400
LEAF=HEAP_BASE+0x500
PAIRS=HEAP_BASE+0x10000
NONE=1<<63
ABSENT=NONE+1
ACCEPT=46


def words(*values):
    return struct.pack('<'+'Q'*len(values),*values)


class Batch(SetRun):
    def __init__(self,im):
        super().__init__(im)
        self.memory.statics[0x64f01d8]=0
        m=self.machine
        for pc,fn in [(0x57e8d40,self.digest),(0x595f880,self.nested)]:
            m.real.skip.add(pc)
            m.calls[pc]=fn
        for slot,fn in [(0x64e64b0,self.stake),(0x64e64c0,self.rule),(0x64e0ad8,self.recover),
                        (0x64e0148,self.update),(0x64e0150,self.finish)]:
            pc=self.memory.statics[slot]
            m.real.skip.add(pc)
            m.slots[pc]=fn

    def stake(self,m):
        assert m.regs[RSI]==self.context
        self.round=m.regs[RDX]
        self.memory.put_bytes(m.regs[RDI],words(ACCEPT,STAKES))

    def rule(self,m):
        h=self.headers[m.regs[RSI]]
        assert self.trace[-1].startswith(str(h.number)+':') and m.regs[RDX]==self.context
        self.memory.write(m.regs[RDI],1,13 if self.failure==f'order{h.number}' else ACCEPT)

    def recover(self,m):
        h=self.headers[m.regs[RSI]-0x130]
        assert self.round==h.selected.fields[4]
        assert self.memory.bytes_at(m.regs[RSI],65)==struct.pack('<8QB',*sig(h.number))
        digest=self.memory.bytes_at(m.regs[RDX],32)
        assert digest==h.fingerprint()
        self.trace.append(f'{h.number}:{digest.hex()}')
        addr=bytearray(ADDRESS)
        if self.failure==f'sig{h.number}':
            addr[-1]^=1
        self.memory.put_bytes(m.regs[RDI],b'\0'+addr)

    def digest(self,m):
        tag,ptr=struct.unpack('<QQ',self.memory.bytes_at(m.regs[RSI],16))
        assert tag==0
        self.memory.put_bytes(m.regs[RDI],self.headers[ptr].fingerprint())

    def nested(self,m):
        assert m.regs[RSI]==self.qc and m.regs[RDX]==self.context
        tag=2 if self.failure=='vote' else ACCEPT
        self.trace.append('qc')
        self.memory.write(m.regs[RDI],1,tag)

    def update(self,m):
        sponge=m.regs[RDI]
        assert self.memory.bytes_at(sponge,0xda)==bytes(208)+words(136)+b'\1\0'
        self.input=self.memory.bytes_at(m.regs[RSI],m.regs[RDX])

    def finish(self,m):
        assert m.regs[RDX]==32 and self.input is not None
        self.memory.put_bytes(m.regs[RSI],hash32(self.input))
        self.input=None

    def alloc(self,blob):
        ptr=self.cursor
        self.memory.put_bytes(ptr,blob)
        self.cursor+=(max(len(blob),1)+15)&~15
        return ptr

    def cert(self,ptr,q):
        # The verifier and digest boundaries supply the normalized votes.
        self.memory.put_bytes(ptr,words(0,8,0,0,*q.fields)+q.digest)

    def header(self,ptr,h):
        self.headers[ptr]=h
        hashes=self.alloc(b''.join(h.hashes))
        n=len(h.hashes)
        self.memory.put_bytes(ptr,words(n,hashes,n))
        if h.timeout is None:
            self.memory.write(ptr+0x18,8,ABSENT)
            self.cert(ptr+0x20,h.simple)
        else:
            self.cert(ptr+0x18,h.simple)
            self.memory.write(ptr+0xa0,8,h.timeout)
            if h.extra:
                self.cert(ptr+0xa8,h.extra)
            else:
                self.memory.write(ptr+0xa8,8,ABSENT)
        self.memory.put_bytes(ptr+0x11c,ADDRESS+struct.pack('<8QB',*sig(h.number)))

    def owners(self,row):
        a=self.alloc(words(2,1)+bytes(0x370))
        b=self.alloc(words(2,1)+bytes(24))
        self.header(a+16,row.header)
        if row.proof:
            h,q=row.proof
            self.header(a+0x188,h)
            self.qc=a+0x300
            self.cert(self.qc,q)
        else:
            self.memory.write(a+0x188,8,NONE)
        attachments=b''
        for digest,payload in row.attachments:
            data=self.alloc(payload)
            owner=self.alloc(words(2,1,len(payload),data,len(payload)))
            attachments+=digest+words(owner)
        n=len(row.attachments)
        self.memory.put_bytes(b+16,words(n,self.alloc(attachments),n))
        return words(a,b)

    def prepare(self,rows,failure,context=CONTEXT):
        self.reset()
        self.context=context
        self.trace=[]
        self.failure=failure
        self.headers={}
        self.qc=None
        self.input=None
        self.cursor=PAIRS+16*len(rows)
        self.memory.put_bytes(context+0x50,words(3,11))
        self.memory.put_bytes(STAKES,words(NONE,LEAF,0,1))
        self.memory.put_bytes(LEAF+0x60,ADDRESS)
        self.memory.write(LEAF+0x13e,2,1)
        self.pairs=b''.join(self.owners(r) for r in rows)
        assert self.cursor<HEAP_BASE+0x60000
        self.memory.put_bytes(PAIRS,self.pairs)
        self.memory.put_bytes(IN,words(len(rows),PAIRS,len(rows)))

    def check(self,rows,start=41,failure='ok'):
        self.prepare(rows,failure)
        result=self.machine.run(0x4facd10,{RDI:RESULT,RSI:IN,RDX:start,RCX:self.context})
        assert result==RESULT and self.top<PAIRS
        tag=self.memory.read(RESULT,1)
        if tag==ACCEPT:
            dest=self.memory.read(RESULT+16,8)
            assert self.memory.read(RESULT+24,8)==len(rows)
            assert self.memory.bytes_at(dest,len(self.pairs))==self.pairs
        for owner in struct.unpack('<'+'Q'*(2*len(rows)),self.pairs):
            assert self.memory.read(owner,8)==(2 if tag==ACCEPT else 1)
        return tag,','.join(self.trace)
