"""Artifact cold starts, verification fallback and single update polls."""
from pathlib import Path
import struct
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'RE-012-node115-gossip-artifact-snapshot'))
from driver import Artifact, EndPoll, ERROR, BASE, LOCK, THREAD
from snapshot import RDI, RSI, RDX, RCX, R8, RAX, load_image, PAIRS


class WriteFailure(Exception):
    pass


class Lifecycle(Artifact):
    def __init__(self,im):
        super().__init__(im)
        m=self.machine
        m.real.skip.remove(0x5942c00)
        for slot,fn in [(0x64e0b18,self.warn),(0x64df6a0,self.failed_write)]:
            addr=self.memory.statics[slot]
            m.real.skip.add(addr)
            m.slots[addr]=fn

    def validate(self,m):
        super().validate(m)
        if self.cache=='bad':
            self.assign(m,struct.pack('<QQ',2,ERROR))

    def log_error(self,m):
        assert m.regs[RDI]==0x43460d
        self.operations.append("warn-cache")

    def warn(self,m):
        assert m.regs[RCX] in (0x649dc70,0x649dc88)
        self.operations.append('warn-index' if m.regs[RCX]==0x649dc88 else 'warn-download')

    def announce(self,m):
        super().announce(m)
        if self.fault=='index':
            m.regs[RAX]=1
            m.regs[RDX]=ERROR

    def download(self,m):
        super().download(m)
        if self.fault=='download':
            self.memory.write(m.regs[RDI],8,ERROR)
            self.memory.write(m.regs[RDI]+0x78,8,2)

    def save(self,m):
        assert m.regs[RCX]==0x649dcb0
        super().save(m)
        if self.fault=='save':
            m.regs[RAX]=ERROR

    def failed_write(self,m):
        assert m.regs[R8]==0x649dcb0
        assert (m.regs[RDI],m.regs[RSI])==(0x9382bc,43)
        assert self.memory.read(m.regs[RDX],8)==ERROR
        self.operations.append('panic')
        raise WriteFailure

    def startup(self,chain,cache,index,fault):
        self.start(False)
        self.chain=chain
        self.cache=cache
        self.miss=cache=='miss'
        self.index=index
        self.fault=fault
        self.new=struct.pack('<QdQQQQdQ',1,0.25,0,1,0,0,0.375,
                             16 if cache=='good' else index)
        self.thread=None
        self.operations=[]
        try:
            addr=self.machine.run(0x4ec71b0,{RDI:chain})
        except WriteFailure:
            return 'panic',self.operations
        value=self.memory.bytes_at(addr+0x6c0,64)
        status,oqf,cap,ptr,head,count,hf,found=struct.unpack('<QdQQQQdQ',value)
        if self.thread:
            assert self.thread[:17]==struct.pack('<QQB',addr,found,chain)
        assert (cap,ptr,head,count)==(0,1,0,0)
        if status==0:
            assert hf==0.0 and found==0
            return 'empty',self.operations
        assert value==self.new
        return str(found),self.operations

    def tick(self,chain,current,index,fault):
        self.start(False)
        self.chain=chain
        self.index=index
        self.fault=fault
        before=self.value([],0.625,False,current,PAIRS)
        self.publish(before)
        self.new=self.value([],0.375,False,index,PAIRS+4096)
        self.operations=[]
        self.memory.put_bytes(THREAD,struct.pack('<QQQ',BASE-16,current,chain))
        try:
            self.machine.run(0x4e4cbb0,{RDI:THREAD})
        except WriteFailure:
            assert self.memory.bytes_at(LOCK+8,64)==before
            assert self.memory.read(THREAD+8,8)==current
            return 'panic',self.operations
        except EndPoll:
            published=self.memory.bytes_at(LOCK+8,64)
            assert published in (before,self.new)
            found=self.memory.read(THREAD+8,8)
            assert found==int.from_bytes(published[56:64],'little')
            return ('updated' if published==self.new else 'kept'),self.operations
        raise AssertionError('missing poll outcome')

