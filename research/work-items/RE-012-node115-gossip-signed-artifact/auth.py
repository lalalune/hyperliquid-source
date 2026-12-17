"""The #115 artifact checker, starting at a pair of lists and a JSON value."""
import subprocess
from payload import (
    Payload, MARK_BASE, RDI, RSI, RDX, RAX, RCX, R8, IN, OUTPUT, SIGS, LEFT, RIGHT,
    sig, key, struct,
)
from machine import ERROR

IV=bytes.fromhex("67e6096a85ae67bb72f36e3c3af54fa57f520e518c68059babd9831f19cde05b")



class Signed(Payload):
    def __init__(self,im,reference):
        super().__init__(im)
        self.reference=reference
        self.hashes_by_input={}
        m=self.machine
        for slot,hook in [(0x64df488,self.detect),(0x64df510,self.update),(0x64df518,self.finish)]:
            pc=self.memory.statics[slot]
            m.real.skip.add(pc)
            m.slots[pc]=hook
        for pc,hook in [(0x4ece1f0,self.failed),(0x4ece230,self.text),
                        (0x4ece7e0,self.format_error),(0x4fb4000,self.invalid),(0x4fb3e30,self.missing)]:
            m.real.skip.add(pc)
            m.calls[pc]=hook

    def detect(self,m):
        m.regs[RAX]=0

    def update(self,m):
        self.hasher=m.regs[RDI]
        ctx=self.memory.bytes_at(self.hasher,148)
        assert ctx[:108]==bytes(64)+IV+bytes(12)
        assert ctx[112:]==IV+bytes(4)
        self.raw=self.memory.bytes_at(m.regs[RSI],m.regs[RDX])
        if self.raw not in self.hashes_by_input:
            digest=subprocess.check_output([self.reference,'--reference'],input=self.raw)
            self.hashes_by_input[self.raw]=bytes.fromhex(digest.decode())
        self.digest=self.hashes_by_input[self.raw]

    def finish(self,m):
        assert m.regs[RSI]==self.hasher
        self.memory.put_bytes(m.regs[RDI],self.digest)

    def failed(self,m):
        self.reason=self.memory.bytes_at(m.regs[RDI],m.regs[RSI]).decode()
        m.regs[RAX]=ERROR

    def text(self,m):
        _,ptr,n=struct.unpack('<QQQ',self.memory.bytes_at(m.regs[RDI],24))
        self.reason=self.memory.bytes_at(ptr,n).decode()
        assert self.reason.startswith('invalid index: ')
        m.regs[RAX]=ERROR

    def format_error(self,m):
        self.reason=self.reason or 'decode'
        m.regs[RAX]=ERROR

    def invalid(self,m):
        self.reason=self.memory.bytes_at(m.regs[RDI],m.regs[RSI]).decode()
        m.regs[RAX]=ERROR

    def missing(self,m):
        m.regs[RAX]=ERROR

    def recover(self,m):
        assert self.memory.bytes_at(m.regs[RDX],32)==self.digest
        raw=self.memory.bytes_at(m.regs[RSI],65)
        assert raw==sig(raw[0])
        self.trace.append(raw[0])
        self.calls+=1
        signer=self.lookup[raw[0]]
        if signer is None:
            self.memory.write(m.regs[RDI],1,1)
            self.memory.write(m.regs[RDI]+8,8,ERROR)
        else:
            self.memory.put_bytes(m.regs[RDI],b'\0'+signer)

    def check(self,chain,value,first,second,expected):
        self.start()
        self.reason=None
        self.trace=[]
        self.raw=self.digest=None
        signers=self.build(LEFT,chain)
        others=self.build(RIGHT,chain)
        self.lookup={0:None,70:key(70),**dict(enumerate(signers,1)),**dict(enumerate(others,11))}
        for i,rows in enumerate((first,second)):
            at=SIGS+0x1000*i
            for j,x in enumerate(rows):
                self.memory.put_bytes(at+72*j,sig(x)+bytes(7))
            self.memory.put_bytes(IN+24*i,struct.pack('<QQQ',len(rows),at,len(rows)))
        self.put(IN+48,value)
        self.machine.run(0x50da0e0,{RDI:OUTPUT,RSI:IN,RDX:chain,
                                   RCX:int(expected is not None),R8:expected or 0})
        return list(self.trace),self.memory.read(OUTPUT,8),self.reason
