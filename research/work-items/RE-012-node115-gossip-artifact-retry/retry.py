"""#115 artifact text acquisition, with no real child, clock or I/O."""
from pathlib import Path
import sys
import struct

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'RE-012-node115-gossip-artifact-envelope'))
from envelope import Envelope, ERROR, TAG, BUF, SHA256, load_image
from payload import IN, OUTPUT, MARK_BASE, HEAP_BASE
from staking_listed_set115 import (
    RDI, RSI, RDX, RAX, RCX, RSP, R13, RBX, STACK_TOP, decode,
)

NAME=b'download_signed_indexed_upload'
TOKEN=b'fixture'
TEXT=HEAP_BASE+0x70000


class Retry(Envelope):
    def __init__(self,im,reference):
        super().__init__(im,reference)
        m=self.machine
        for slot,fn in [(0x64e0ee0,self.command),(0x64e0ee8,self.arg),(0x64e0ef0,self.output),
                        (0x64df6e8,self.format)]:
            pc=self.memory.statics[slot]
            m.real.skip.add(pc)
            m.slots[pc]=fn
        for pc,fn in [(0x1538460,self.drop_command),(0x1536a10,self.error_value),
                      (0x14cbdd0,self.error_value),(0x14cc950,self.error_value),
                      (0x14ccb10,self.bad_number)]:
            m.real.skip.add(pc)
            m.calls[pc]=fn
        self.memory.statics[0x64e11e8]=MARK_BASE+0x64e11e8
        m.slots[MARK_BASE+0x64e11e8]=self.sleep

    def command(self,m):
        assert self.memory.bytes_at(m.regs[RSI],m.regs[RDX])==b'/bin/sh'
        self.command_ptr=m.regs[RDI]
        self.args=[]

    def arg(self,m):
        assert m.regs[RDI]==self.command_ptr
        self.args.append(self.memory.bytes_at(m.regs[RSI],m.regs[RDX]))

    def drop_command(self,m):
        assert m.regs[RDI]==self.command_ptr

    def output(self,m):
        assert self.args==[b'-c',TOKEN] and m.regs[RSI]==self.command_ptr
        status,raw=self.script[len(self.attempts)]
        self.attempts.append(status)
        if status==-1:
            out=struct.pack('<QQ',TAG,ERROR)
        else:
            at=self.block(len(raw))
            if raw:
                self.memory.put_bytes(at,raw)
            out=struct.pack('<7Q',len(raw),at,len(raw),0,1,0,status)
        self.memory.put_bytes(m.regs[RDI],out)

    def format(self,m):
        assert m.regs[RSI] in (0x44b859,0x442e16),hex(m.regs[RSI])
        self.formats.append(hex(m.regs[RSI]))
        if m.regs[RSI]==0x44b859:
            label=self.memory.read(m.regs[RDX],8)
            ptr,n=struct.unpack('<QQ',self.memory.bytes_at(label,16))
            assert self.memory.bytes_at(ptr,n)==NAME
        self.memory.put_bytes(m.regs[RDI],struct.pack('<QQQ',0,1,0))

    def error_value(self,m):
        m.regs[RAX]=ERROR

    def bad_number(self,m):
        self.number_error=m.regs[RDI]
        m.regs[RAX]=ERROR

    def sleep(self,m):
        assert m.regs[RDI]==1 and m.regs[RSI]==0 and m.regs[RDX]==m.regs[RCX]
        ptr=m.regs[RDX]
        secs,nanos=struct.unpack('<QQ',self.memory.bytes_at(ptr,16))
        self.waits.append([secs,nanos])
        if self.interrupt:
            self.interrupt=False
            self.memory.put_bytes(ptr,struct.pack('<QQ',0,250000000))
            m.regs[RAX]=4
        else:
            m.regs[RAX]=0

    def acquire(self,script,interrupt=False):
        self.start()
        self.script=script
        self.attempts=[]
        self.waits=[]
        self.formats=[]
        self.interrupt=interrupt
        self.memory.put_bytes(IN,self.string(TOKEN.decode())+struct.pack('<QQQ',TAG,0,0))
        self.machine.run(0x1535e50,{RDI:OUTPUT,RSI:IN,RDX:0x91c2b0,RCX:len(NAME)})
        cap,ptr,n=struct.unpack('<QQQ',self.memory.bytes_at(OUTPUT,24))
        if cap==TAG:
            assert ptr==ERROR
            return None
        assert n<=cap
        return self.memory.bytes_at(ptr,n) if n else b''

    def index(self,script):
        self.number_error=None
        value=self.acquire(script)
        m=self.machine
        stack=STACK_TOP-0x2000
        m.regs[RSP]=stack
        m.regs[R13]=0
        m.regs[RBX]=TAG
        self.memory.write(stack+0x78,8,0)
        self.memory.copy(stack+0x90,OUTPUT,24)
        pc=0x15882ac
        for _ in range(10000):
            if pc==0x15882f6:
                assert m.regs[RAX] in (0,1)
                if m.regs[RAX]:
                    assert m.regs[RDX]==ERROR
                    return None
                assert value is not None
                return m.regs[RDX]
            if pc not in m.cache:
                m.cache[pc]=decode(m.read_code,pc)
            m.seen.add(pc)
            m.steps+=1
            pc=m.step(m.cache[pc])
        raise AssertionError('index step limit')

