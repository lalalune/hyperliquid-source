"""Interpret #115 downloaded artifact JSON through the signature checks."""
from pathlib import Path
import struct
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'RE-012-node115-gossip-signed-artifact'))
from auth import Signed
from machine import ERROR
from payload import BUF, TAG, LEFT, RIGHT, HEAP_BASE, SHA256, load_image
from staking_listed_set115 import (
    decode, RAX, RDI, RSI, RDX, RSP, RBP, R12, R13, R14, STACK_TOP,
)

TLS=HEAP_BASE+0x70000
FS=(0x4e2fa59,0x4e2fa92,0x4e2fa97,0x4e2fac0,0x4e2fb06,0x4e2fb0c)


class Envelope(Signed):
    def __init__(self,im,reference):
        super().__init__(im,reference)
        self.machine.real.skip.add(0x5c56920)
        self.machine.calls[0x5c56920]=self.position
        # The object builder reads and advances a thread-local hash seed.
        # Map only those six FS-relative instructions to synthetic TLS.
        m=self.machine
        for pc in FS:
            assert m.read_code(pc,1)==b'\x64'
            row=decode(m.read_code,pc+1)
            assert row.op in ('movx','inc','cmp')
            for k in ('a','b'):
                op=getattr(row,k)
                if op and op[0]=='m':
                    assert op[1] in (R13,R14) and op[2] is None and op[4] in (0,16)
                    setattr(row,k,op[:4]+(op[4]+TLS+0x450,op[5]))
            row.va=pc
            row.size+=1
            m.cache[pc]=row

    def position(self,m):
        # The diagnostic line/column helper calls runtime CPU dispatch.
        ptr,n,pos=(m.regs[k] for k in (RDI,RSI,RDX))
        assert pos<=n
        raw=self.memory.bytes_at(ptr,pos)
        m.regs[RAX]=1+raw.count(b'\n')
        m.regs[RDX]=len(raw.rsplit(b'\n',1)[-1])
        m.keep_rdx=True

    def recover(self,m):
        assert self.memory.bytes_at(m.regs[RDX],32)==self.digest
        raw=self.memory.bytes_at(m.regs[RSI],65)
        signer=self.lookup.get(raw)
        self.trace.append(raw.hex()+'='+(signer.hex() if signer else '-'))
        self.calls+=1
        if signer is None:
            self.memory.write(m.regs[RDI],1,1)
            self.memory.write(m.regs[RDI]+8,8,ERROR)
        else:
            self.memory.put_bytes(m.regs[RDI],b'\0'+signer)

    def text_output(self,raw):
        # Successful child status. Resume at the input to the native UTF-8
        # check and stop after trimming or before constructing an error.
        m=self.machine
        stack=STACK_TOP-0x1800
        m.regs[RSP]=stack
        from staking_listed_set115 import R15
        m.regs[R15]=BUF
        self.memory.write(stack+0x30,8,len(raw))
        self.memory.put_bytes(BUF,raw)
        pc=0x15368a7
        for _ in range(m.step_limit):
            if pc==0x15368d7:
                return None
            if pc==0x1536954:
                return self.memory.bytes_at(m.regs[RAX],m.regs[RDX])
            if pc not in m.cache:
                m.cache[pc]=decode(m.read_code,pc)
            m.steps+=1
            m.seen.add(pc)
            pc=m.step(m.cache[pc])
        raise AssertionError('step limit')

    def download(self,raw,expected=32,chain=2,seed=1,*,prepared=False):
        self.start()
        self.reason=None
        self.trace=[]
        self.raw=self.digest=None
        self.trimmed=raw if prepared else self.text_output(raw)
        if self.trimmed is None:
            return 'utf8'
        raw=self.trimmed
        first=self.build(LEFT,chain)
        second=self.build(RIGHT,chain)
        self.lookup={bytes([i])+bytes(31)+b'\x02'+bytes(31)+b'\x1b':addr
                     for i,addr in [*enumerate(first,1),*enumerate(second,11)]}
        assert len(raw)<0x20000
        self.memory.put_bytes(BUF,raw)
        self.memory.put_bytes(TLS,bytes(range(seed,seed+16))+b'\1')
        m=self.machine
        stack=STACK_TOP-0x2000
        m.regs[RSP]=stack
        m.regs[R12]=BUF
        m.regs[R13]=expected
        m.regs[R14]=TAG
        m.regs[RBP]=chain
        self.memory.write(stack+0x10,8,len(raw))
        pc=0x50d99e4
        for _ in range(m.step_limit):
            if pc==0x50d9a32:
                assert self.digest is None and not self.trace
                return 'envelope'
            if pc==0x50d9af8:
                assert self.digest is not None
                status=self.memory.read(stack,8)
                if status==2:
                    assert self.reason
                    return self.reason
                assert status in (0,1)
                _,oqf,cap,ptr,head,n,hf,index=struct.unpack('<8Q',self.memory.bytes_at(stack,64))
                assert cap!=TAG and n<=cap
                rows=[self.memory.bytes_at(ptr+40*((head+i)%cap),40).hex() for i in range(n)]
                return '|'.join([str(index),f'{hf:016x}',f'{oqf:016x}' if status else '',','.join(rows)])
            if pc==0x50da0e0:
                assert m.regs[RSI]==stack+0x78 and m.regs[RDI]==stack
            if pc not in m.cache:
                m.cache[pc]=decode(m.read_code,pc)
            m.steps+=1
            m.seen.add(pc)
            pc=m.step(m.cache[pc])
        raise AssertionError('step limit')

