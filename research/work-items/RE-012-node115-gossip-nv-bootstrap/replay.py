"""Interpret the #115 parent check, attachment lookup, completed queries,
yield/resume, NV delivery and post-bootstrap live-row continuation."""
from pathlib import Path
import sys
import struct

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'RE-012-node115-gossip-nv-delivery'))
from delivery import (Delivery, F, STATE, LOCK, CONFIG, QUEUE, COUNT, TIMER,
                      OK, MAX, words, bits, load_image, batch, wire, SHA256)
from runner import PAIRS
from staking_listed_set115 import RAX, RBX, RDI, RSI, RDX, RCX, R14, R12, RSP

ENTRY=0x5a82670
F+=0x4000  # Keep nested future copies separate from the execution fixture.
WAKER=F+0x3100


class Done(Exception):
    pass


class Replay(Delivery):
    def __init__(self,im):
        super().__init__(im)
        m=self.machine
        for pc in (0x5a4fa00,0x5a45c10,0x5c842e0,0x5c84210,0x5a4a630,
                   0x5a4a380,0x59d3250,0x5aa9050):
            m.real.skip.add(pc)
            m.calls[pc]=self.discard
        for slot,fn in [(0x64e0848,self.runtime),(0x64e0520,self.wake),(0x64df6e8,self.render),
                        (0x64df6b8,self.span),(0x64e1358,self.deadline)]:
            pc=self.memory.statics[slot]
            m.real.skip.add(pc)
            m.slots[pc]=fn
        self.insn=m.step
        m.step=self.step

    def discard(self,m):
        m.regs[RAX]=WAKER+0x100
        m.regs[RDX]=0
        m.keep_rdx=True

    def runtime(self,m):
        m.regs[RAX]=0
        m.regs[RDX]=WAKER+0x100
        m.keep_rdx=True

    def deadline(self,m):
        m.regs[RAX]=0

    def wake(self,m):
        assert m.regs[RSI]==0x64b9570 and m.regs[RDI]==WAKER+8
        self.yields+=1

    def report(self,m):
        if m.regs[RCX] in (0x64b9158,0x64b9170):
            return super().report(m)
        self.reports.add(m.regs[RSI])

    def warn(self,m):
        self.reports.add(m.regs[RDI])

    def render(self,m):
        read=self.memory.read
        fmt=m.regs[RSI]
        if fmt==0x435d94:
            values=[read(read(m.regs[RDX]+16*i,8),8) for i in range(2)]
            self.label='mismatch:%d:%d'%tuple(values)
        elif fmt==0x44af2d:
            self.label='timeout'
        else:
            raise AssertionError(hex(fmt))
        self.memory.put_bytes(m.regs[RDI],words(0,1,0))

    def span(self,m):
        assert (m.regs[RDI],m.regs[RSI],m.regs[RDX])==(0x93bb0e,53,0x64b92e8)
        self.label='span'
        raise Done

    def step(self,op):
        pc=op.va
        m=self.machine
        reg=m.regs
        put=self.memory.put_bytes
        read=self.memory.read
        sp=reg[RSP]
        self.pc=pc
        if pc==0x5a826b5 and self.initial:
            self.initial=False
            return 0x5a874fe
        if pc==0x57f5ee0:
            self.lookups.append(self.memory.bytes_at(reg[RSI],32))
        if pc==0x5a87a6a and read(sp+0x3190,1)==28:
            self.missing=self.memory.bytes_at(sp+0x3191,32)
        if pc==0x5a8321a:
            assert reg[R12]==WAKER+0x100+300
        if pc==0x5a83346:
            reg[RAX]=2 # TLS selects the ordinary completed poll.
            return 0x5a8338f
        if pc==0x5a83698:
            name,n,first,last=struct.unpack('<4Q',self.memory.bytes_at(F+0x2d0,32))
            assert self.memory.bytes_at(name,n)==b'node_bootstrap_query'
            self.queries.append(f'{first}:{last}')
            if not self.replies:
                self.label='request'
                raise Done
            assert reg[RDI]==sp+0x1420 and reg[RSI]==F+0x1fa8
            assert self.memory.bytes_at(reg[RSI]+8,16)==words(first,last)
            assert read(read(reg[RSI]+24,8),4)==read(F+0x1a0,4)
            self.caller=reg.copy()
        if pc==0x5a6a7fa:
            assert (reg[RAX],reg[RDX]&0xffffffff)==(10,0)
            assert read(reg[RBX]+0x478,8)==0x93af2a and read(reg[RBX]+0x480,8)==18
            reg[:]=self.caller
            sp=reg[RSP]
            reply=self.replies.pop(0)
            if reply=='peer':
                out=words(OK,3,1,4,0,0)
            elif reply=='other':
                out=words(OK,2,0,0,0,0)
            elif reply=='rpc':
                out=words(47,0,0,0,0,0)
            elif reply=='timeout':
                out=words(69,0,0,0,0,0)
            else:
                out=words(OK,3,0,reply,self.cursor_row,reply)
                self.cursor_row+=16*reply
            put(sp+0x1420,out+bytes(32))
            put(F+0x2d30,bytes([1]))
            reg[RAX]=sp+0x1420
            return 0x5a8369d
        if pc==0x5a841bc:
            # The timeout error's display owner has just been formatted.
            return 0x5a841c1
        if pc in (0x5a82d3c,0x5a8438a):
            assert read(reg[RSI],8)==F
            a,b=struct.unpack('<QQ',self.memory.bytes_at(reg[RSI]+8,16))
            if pc==0x5a8438a:
                self.label='live'
                assert a==self.live
                if self.owner!='present':
                    n=read(b+32,8)
                    assert n==len(self.attachments)
                    for i,(digest,blob) in enumerate(self.attachments):
                        at=read(b+24,8)+40*i
                        assert self.memory.bytes_at(at,32)==digest
                        item=read(at+32,8)
                        assert self.memory.bytes_at(read(item+24,8),read(item+32,8))==blob
            self.workers.append(self.indices[a])
        if pc==0x5a8779e:
            tag=reg[R14]&255
            if tag==68:
                if self.missing:
                    self.label='missing:'+self.missing.hex()
                elif self.label!='live':
                    self.label='old'
            elif tag==46:
                if not self.label.startswith(('mismatch','timeout')):
                    self.label='full'
            elif tag==48:
                self.label='parent:'+str(reg[R12])
            elif tag==50:
                self.label=f'peer:{reg[R12]}:{read(sp+0x590,8)}'
            else:
                self.label=str(tag)
            raise Done
        return self.insn(op)

    def publish(self,m):
        read=self.memory.read
        assert read(LOCK+16,1)==0 and m.regs[RDI]==QUEUE+0x80
        self.published.append(self.indices[read(m.regs[RSI],8)])
        self.sent+=1

    def check_block(self,rows,start=41,pending=0,replies=(),owner='present',stop='ok'):
        self.prepare(rows,stop,STATE)
        self.initial=True
        self.owner=owner
        self.settings=(None,)
        self.stop=stop
        self.times=(0,)
        self.samples=self.sent=self.ticks=self.yields=0
        self.published=[]
        self.events=[]
        self.lookups=[]
        self.workers=[]
        self.label=''
        self.missing=None
        self.queries=[]
        self.replies=list(replies)
        self.cursor_row=PAIRS+16*pending
        put=self.memory.put_bytes
        read=self.memory.read
        self.indices={read(PAIRS+16*i,8):i for i in range(len(rows))}
        self.live=read(PAIRS+16*(len(rows)-1),8)
        self.attachments=rows[-1].attachments
        assert self.cursor<F
        put(F,bytes(0x3100))
        put(F+0x1a0,words(0x0100007f))
        if pending:
            capacity=max(4,1<<(pending-1).bit_length())
            self.machine.regs[RDI]=capacity*16
            self.h_malloc(self.machine)
            buf=self.machine.regs[RAX]
            put(buf,self.pairs[:pending*16])
            put(F,words(capacity,buf,pending))
        else:
            put(F,words(0,8,0))
        put(F+0xc8,words(QUEUE,COUNT))
        put(F+0xf0,words(LOCK,CONFIG,3,11,start))
        put(LOCK+16,words(0))
        put(STATE+0x20,words(0))
        put(STATE+0x60,words(0))
        put(STATE+0x88,words(bits(0.7)))
        put(QUEUE,bytes(0x200))
        put(COUNT+16,words(0))
        put(WAKER,words(WAKER+8,0))
        if stop=='closed':
            put(QUEUE+0x1c0,words(1))
        put(F+0x2d70,self.pairs[-16:] if owner=='present' else words(self.live,0))
        if owner!='present':
            b=read(PAIRS+16*len(rows)-8,8)
            rows_at=read(b+24,8)
            ring=sorted(self.memory.bytes_at(rows_at+40*i,40)
                        for i in range(min(int(owner),len(self.attachments))))
            # Physical order wraps after the first live key.
            head=len(ring)+1
            buf=self.alloc(b''.join(ring[1:])+bytes(40*2)+b''.join(ring[:1]))
            put(F+0x148,words(len(ring)+2,buf,head,len(ring)))
        self.reports=set()
        try:
            for _ in range(200):
                value=self.machine.run(ENTRY,{RDI:F,RSI:WAKER})
                assert value&255==1
                assert [read(F+i,1) for i in (0x1a5,0x223,0x2c9,0x2d9)]==[5,3,5,3]
            raise AssertionError('resumption limit')
        except Done:
            pass
        except Exception:
            print('last',hex(self.pc),self.label,self.queries[-3:],self.workers[-3:])
            raise
        assert self.top<PAIRS and read(COUNT+16,8)==self.sent
        def seq(values):
            return ','.join(map(str,values)) or '-'
        n=read(F+16,8)
        retained=[self.indices[read(read(F+8,8)+16*i,8)] for i in range(n)]
        return (self.label,seq(self.queries),self.yields,seq(self.published),
                seq(retained),read(F+0x110,8),seq(key.hex() for key in self.lookups))
