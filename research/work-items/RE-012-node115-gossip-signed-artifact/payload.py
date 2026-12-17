"""Projection of #115's in-memory JSON values for the artifact payload."""
from pathlib import Path
import sys
import struct

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'RE-012-node115-gossip-map-quorum'))
from machine import Maps, load_image, LEFT, HEAP_BASE, RDI, RSI, RCX, RDX, R8, RAX, sig, key
from staking_listed_set115 import MARK_BASE
from policy import RIGHT, SHA256

START=HEAP_BASE+0x80000
VEC=HEAP_BASE+0x300
IN=HEAP_BASE+0x400
OUTPUT=HEAP_BASE+0x700
SIGS=HEAP_BASE+0x38000
BUF=HEAP_BASE+0x40000
CAP=0x20000
TAG=1<<63


class Payload(Maps):
    def __init__(self,image):
        super().__init__(image)
        from decimal_ops import install
        install(self.machine)
        for slot,hook in [(0x64df750,self.fill),(0x64df9f8,self.h_cmp)]:
            self.memory.statics[slot]=MARK_BASE+slot
            self.machine.slots[MARK_BASE+slot]=hook

    def fill(self,m):
        addr=m.regs[RDI]
        self.memory.put_bytes(addr,bytes([m.regs[RSI]&255])*m.regs[RDX])
        m.regs[RAX]=addr

    def start(self):
        self.init()
        self.alloc=START

    def block(self,n):
        if not n:
            return 1
        at=self.alloc
        self.alloc+=(n+15)&~15
        assert self.alloc<HEAP_BASE+0x3f0000
        self.live[at]=n
        self.memory.put_bytes(at,bytes(n))
        return at

    def string(self,s):
        raw=s.encode()
        p=self.block(len(raw))
        if raw:
            self.memory.put_bytes(p,raw)
        return struct.pack('<QQQ',len(raw),p,len(raw))

    def put(self,dest,value):
        if value is None:
            data=struct.pack('<Q',TAG)
        elif isinstance(value,bool):
            data=struct.pack('<QQ',TAG+1,int(value))
        elif isinstance(value,int):
            data=struct.pack('<QQQ',TAG+2,int(value<0),value%(1<<64))
        elif isinstance(value,float):
            data=struct.pack('<QQd',TAG+2,2,value)
        elif isinstance(value,str):
            data=struct.pack('<Q',TAG+3)+self.string(value)
        elif isinstance(value,list):
            ptr=self.block(72*len(value))
            for i,item in enumerate(value):
                self.put(ptr+72*i,item)
            data=struct.pack('<QQQQ',TAG+4,len(value),ptr,len(value))
        elif isinstance(value,dict):
            ptr=self.block(104*len(value))
            for i,(name,item) in enumerate(value.items()):
                self.memory.put_bytes(ptr+104*i,self.string(name))
                self.put(ptr+104*i+24,item)
            # The dense entries are observed by iteration. An unused
            # secondary hash table has no buckets in this projection.
            data=struct.pack('<QQQQQQQ',len(value),ptr,len(value),1,0,0,len(value))
        else:
            raise TypeError(value)
        self.memory.put_bytes(dest,data.ljust(72,bytes(1)))

    def encode(self,value):
        self.start()
        self.put(IN,value)
        self.memory.put_bytes(VEC,struct.pack('<QQQQ',VEC+8,CAP,BUF,0))
        self.machine.run(0x50a3d90,{RDI:IN,RSI:VEC})
        n=self.memory.read(VEC+24,8)
        assert n<CAP
        return self.memory.bytes_at(BUF,n)

    def decode_node(self,value):
        self.start()
        self.put(IN,value)
        self.machine.run(0x4d51ec0,{RDI:OUTPUT,RSI:IN,RDX:0x935f75,RCX:20,R8:0x64b0998})
        return self.memory.bytes_at(OUTPUT,64)
