"""Input and cache serializers of the signed node artifact in #115."""
from pathlib import Path
import struct
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'RE-012-node115-gossip-artifact-envelope'))
from envelope import Envelope, ERROR, BUF, TAG, SHA256, load_image, STACK_TOP, LEFT, RIGHT
from payload import IN, OUTPUT, RDI, RSI, RDX, RAX, RCX, R8

PATH=b'/offline/hyperliquid_data/node_artifact_2.json'


class Cache(Envelope):
    def __init__(self,im,reference):
        super().__init__(im,reference)
        m=self.machine
        for slot,fn in [(0x64e0028,self.directory),(0x64e09e8,self.write),
                        (0x64e0950,self.exists),(0x64e09c0,self.read)]:
            pc=self.memory.statics[slot]
            m.real.skip.add(pc)
            m.slots[pc]=fn
        for pc in [0x50dd4f0,0x50dd610]:
            m.real.skip.add(pc)
            m.calls[pc]=self.read_error

    def text(self,m):
        if self.io!=['exists']:
            return super().text(m)
        _,ptr,n=struct.unpack('<QQQ',self.memory.bytes_at(m.regs[RDI],24))
        self.reason=self.memory.bytes_at(ptr,n).decode()
        assert self.reason.startswith('missing file: ')
        m.regs[RAX]=ERROR

    def position(self,m):
        if m.regs[RDX]==0:
            # Empty input may carry the dangling pointer 1.
            m.regs[RDI]=BUF
        super().position(m)

    def directory(self,m):
        assert self.memory.bytes_at(m.regs[RDI],m.regs[RSI])==PATH
        self.io.append('directory')
        m.regs[RAX]=ERROR if self.fail=='directory' else 0

    def write(self,m):
        assert m.regs[R8]==0x649dcb0
        assert self.memory.bytes_at(m.regs[RDX],m.regs[RCX])==PATH
        self.io.append('write')
        self.saved=self.memory.bytes_at(m.regs[RDI],m.regs[RSI])
        m.regs[RAX]=ERROR if self.fail=='write' else 0

    def exists(self,m):
        assert self.memory.bytes_at(m.regs[RDI],m.regs[RSI])==PATH
        self.io.append('exists')
        m.regs[RAX]=int(self.fail!='missing')

    def read(self,m):
        assert self.memory.bytes_at(m.regs[RSI],m.regs[RDX])==PATH
        self.io.append('read')
        if self.fail=='read':
            data=struct.pack('<QQ',TAG,ERROR)
        else:
            data=self.string(self.saved.decode())
        self.memory.put_bytes(m.regs[RDI],data)

    def read_error(self,m):
        m.regs[RAX]=ERROR

    def save(self,raw,fail=None):
        self.io=[]
        self.saved=None
        self.fail=fail
        answer=self.download(raw)
        if answer in ('envelope','utf8'):
            return answer
        # After the verifier, the copy at +0x78 contains the unmodified
        # signed value. Also exercise the codec in isolation for bad votes.
        self.memory.copy(IN,STACK_TOP-0x2000+0x78,120)
        self.memory.put_bytes(BUF,PATH)
        result=self.machine.run(0x50de520,{RDI:IN,RSI:BUF,RDX:len(PATH),RCX:0x649dcb0})
        assert result==(ERROR if fail else 0)
        return answer

    def load(self,saved,fail=None):
        self.start()
        self.io=[]
        self.saved=saved
        self.fail=fail
        self.reason=None
        self.raw=self.digest=None
        self.trace=[]
        self.memory.put_bytes(BUF,PATH)
        self.machine.run(0x50db530,{RDI:IN,RSI:BUF,RDX:len(PATH),RCX:0x64b6778})
        if self.memory.read(IN,8)==TAG:
            return 'cache'
        first=self.build(LEFT,2)
        second=self.build(RIGHT,2)
        self.lookup={bytes([i])+bytes(31)+b'\x02'+bytes(31)+b'\x1b':addr
                     for i,addr in [*enumerate(first,1),*enumerate(second,11)]}
        self.machine.run(0x50da0e0,{RDI:OUTPUT,RSI:IN,RDX:2,RCX:0,R8:0})
        if self.memory.read(OUTPUT,8)==2:
            assert self.reason
            return self.reason
        return self.memory.read(OUTPUT+56,8)

