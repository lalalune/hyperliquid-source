"""Exercise the startup loader and exactly one announcement check per call."""
from snapshot import (
    Snapshot, HEAP_BASE, LOCK, BASE, RAX, RDI, RSI, RDX, RCX, R8, R9, struct,
)
from machine import ERROR

THREAD=HEAP_BASE+0x24000


class EndPoll(Exception):
    pass


class Artifact(Snapshot):
    def __init__(self,im):
        super().__init__(im)
        m=self.machine
        for pc,fn in [
            (0x50d96c0,self.download),(0x59429e0,self.path),(0x50de520,self.save),
            (0x50db530,self.cached),(0x50da0e0,self.validate),(0x4e51c50,self.ignore),
            (0x5942c00,self.ignore),
        ]:
            m.real.skip.add(pc)
            m.calls[pc]=fn
        for slot,fn in [(0x64e1378,self.announce),(0x64df6e8,self.format_path),
                        (0x64e0f70,self.sleep),(0x64e1078,self.identity),
                        (0x64e5c00,self.metrics),(0x64e1750,self.spawn)]:
            pc=self.memory.statics[slot]
            m.real.skip.add(pc)
            m.slots[pc]=fn
        self.memory.statics[self.memory.statics[0x64e5bf8]]=0

    def ignore(self,m):
        pass

    def identity(self,m):
        self.memory.put_bytes(m.regs[RDI],bytes(40))

    def metrics(self,m):
        self.memory.put_bytes(m.regs[RDI],bytes(0x2a8))

    def spawn(self,m):
        assert self.memory.bytes_at(m.regs[RDI],m.regs[RSI])==b'node artifact updater'
        self.thread=self.memory.bytes_at(m.regs[RDX],24)
        self.operations.append('spawn')

    def path(self,m):
        assert m.regs[RSI]==0x649dbf8
        self.memory.put_bytes(m.regs[RDI],struct.pack('<QQQ',0,1,0))

    def assign(self,m,data):
        self.memory.put_bytes(m.regs[RDI],data)

    def cached(self,m):
        self.operations.append('cache')
        if self.miss:
            self.assign(m,struct.pack('<QQ',1<<63,ERROR))
        else:
            self.assign(m,bytes(120))

    def validate(self,m):
        assert m.regs[RDX]==self.chain and m.regs[RCX]==0
        self.operations.append('verify')
        self.assign(m,self.new)

    def announce(self,m):
        assert self.memory.bytes_at(m.regs[RSI],m.regs[RDX])==b'node-artifact-2'
        assert m.regs[RDI]==self.chain
        self.operations.append('index')
        m.regs[RAX]=0
        m.keep_rdx=True
        m.regs[RDX]=self.index

    def format_path(self,m):
        assert m.regs[RSI]==0x439f00
        self.assign(m,struct.pack('<QQQ',0,1,0))

    def download(self,m):
        assert m.regs[RSI]==self.chain and m.regs[RDX]==self.index
        self.operations.append('download')
        self.assign(m,bytes(0x30)+struct.pack('<Q',(1<<63)+3)+bytes(0x40)+self.new)

    def save(self,m):
        self.operations.append('save')
        m.regs[RAX]=0

    def sleep(self,m):
        assert m.xmm[0]&((1<<64)-1)==0x4014000000000000
        self.operations.append('sleep')
        raise EndPoll

    def boot(self,chain,miss,initial):
        self.start(False)
        self.chain=chain
        self.miss=miss
        self.index=initial
        self.new=struct.pack('<QQQQQQdQ',1,0x55,0,1,0,0,0.375,initial)
        self.thread=None
        self.operations=[]
        addr=self.machine.run(0x4ec71b0,{RDI:chain})
        assert self.live[addr]==0x708
        if self.thread:
            assert self.thread[:17]==struct.pack('<QQB',addr,initial,chain)
        return self.memory.bytes_at(addr+0x6c0,64),self.operations

    def poll(self,current,index,new):
        self.chain=2
        self.index=index
        self.new=new
        self.operations=[]
        self.memory.put_bytes(THREAD,struct.pack('<QQQ',BASE-16,current,self.chain))
        try:
            self.machine.run(0x4e4cbb0,{RDI:THREAD})
        except EndPoll:
            return self.memory.read(THREAD+8,8),self.operations
        raise AssertionError('no sleep')
