"""#115 NV consumer with the optional hourly mempool writer present."""
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
BASE = HERE.parent/'RE-012-node115-gossip-nv-session'
sys.path.insert(0,str(BASE))
from consumer import (Session, F, words, RAX, RCX, RDI, RSI, RDX, RSP,
                      SHA256, load_image, hash32)
from inputs import sample
from staking_listed_set115 import Insn

ZERO = 1 << 63
STAMP = b'"1970-01-01T00:00:00"'
KINDS = {0:'msg',0x94:'one',0xba:'two'}


class Mempool(Session):
    def __init__(self,im):
        super().__init__(im)
        m = self.machine
        assert m.read_code(0x15165f8,4) == bytes.fromhex("f30f5ac0")
        m.cache[0x15165f8] = Insn(0x15165f8,4,"cvtss2sd")
        for pc,fn in [(0x36b6980,self.action), (0x36ac420,self.action),
                      (0x3c262a0,self.action), (0x4d89700,self.json_action),
                      (0x14c37f0,self.sink), (0x4fcd860,self.timestamp),
                      (0x5a4a6f0,self.discard), (0x5b4f2c0,self.discard),
                      (0x36e0b50,self.discard)]:
            m.real.skip.add(pc)
            m.calls[pc] = fn
        dest = self.memory.statics[0x64e0f80]
        m.real.skip.add(dest)
        m.slots[dest] = self.rotation

    def render(self,m):
        if "recover" in self.flow:
            self.memory.put_bytes(m.regs[RDI],words(0,1,0))
            return
        super().render(m)

    def recover(self,m):
        if self.pc != 0x36abcd5:
            return super().recover(m)
        sig = self.blob[-65:]
        assert self.memory.bytes_at(m.regs[RSI],65) == sig[31::-1]+sig[63:31:-1]+sig[-1:]
        signed = self.memory.bytes_at(m.regs[RDX],32)
        assert signed == hash32(self.blob[:-65])
        self.digest = signed.hex()
        self.flow.append('recover')
        out = words(1,0) if self.failed else b'\0'+bytes(range(20))
        self.memory.put_bytes(m.regs[RDI],out)

    def action(self,m):
        pc = self.pc
        ptr,n = m.regs[RSI],m.regs[RDX]
        if pc == 0x38d9829:
            ptr,n = struct.unpack('<QQ',self.memory.bytes_at(ptr,16))
        raw = self.memory.bytes_at(ptr,n)
        kind = {0x38d9829:0,0x38d972a:1,0x38d98a1:2}[pc]
        self.actions.append(str(kind)+':'+raw.hex())
        self.flow.append('action')
        out = m.regs[RDI]
        self.memory.put_bytes(out,bytes(0xf0))
        rejected = raw != b'valid'
        if kind:
            self.memory.write(out,2,0x8b if rejected else 0x1a2)
        elif rejected:
            self.memory.write(out,8,0xe2)

    def rotation(self,m):
        assert m.regs[RSI] == F+0x18
        self.memory.put_bytes(m.regs[RDI],words(0,ZERO))
        self.flow.append('rotate')

    def append(self,ptr,raw):
        at = self.memory.read(ptr,8)
        cap,buf,n = struct.unpack('<3Q',self.memory.bytes_at(at,24))
        assert n+len(raw)<=cap
        self.memory.put_bytes(buf+n,raw)
        self.memory.write(at+16,8,n+len(raw))

    def json_action(self,m):
        kind = KINDS[self.memory.read(m.regs[RDI],8)]
        self.append(m.regs[RSI],b'"'+kind.encode()+b'"')
        m.regs[RAX] = 0

    def timestamp(self,m):
        self.append(m.regs[RDI],STAMP)
        m.regs[RAX] = 0

    def sink(self,m):
        assert m.regs[RDI] == F+0x60
        self.line = self.memory.bytes_at(m.regs[RDX],m.regs[RCX])
        self.flow.append('write')

    def step(self,op):
        pc,m = op.va,self.machine
        self.pc = pc
        if pc == 0x15165f8:
            single = struct.unpack("<f",struct.pack("<I",m.xmm[0] & 0xffffffff))[0]
            m.xmm[0] = (m.xmm[0] >> 64 << 64) | int.from_bytes(struct.pack("<d",single),"little")
            return op.next
        if pc == 0x5097a7a:
            assert op.target == 0x4d89700
            self.json_action(m)
            return m.pop()
        if pc == 0x5a887cc:
            self.flow.append('hash')
            if self.enabled:
                self.memory.write(F+0x18,8,0)
        if pc == 0x5a887e6:
            self.flow.append('decode')
        if pc == 0x5a887ec:
            self.tag = self.memory.read(m.regs[RSP]+0x5c0,2)
        if pc == 0x5a88864:
            self.flow.append('record')
            assert m.regs[RSI] == F+0x18
            p = m.regs[RDX]
            assert self.memory.bytes_at(p+16,32) == hash32(self.blob)
        if pc == 0x5a88977:
            self.flow.append('insert')
        if pc == 0x5a88999:
            self.flow.append('send')
        if pc == 0x5a87d03:
            self.flow.append('yield')
        return super().step(op)

    def fixture(self,data,enabled=True,failed=False,closed=False):
        self.enabled,self.failed = enabled,failed
        self.tag = self.digest = '-'
        self.line = b''
        self.actions = []
        self.flow = []
        case = sample(lengths=(),target=40,closed=(0,) if closed else ())
        case['blobs'] = [data]
        observed = self.observe(**case)
        assert observed[3] == '0'
        return (str(self.tag),self.digest,','.join(self.actions) or '-',
                self.line.hex() or '-',','.join(self.flow),observed[4])


def span(kind=0,vault=0,front=0,expiry=0,body=b'valid',sig=None,nonce=9):
    sig = sig if sig is not None else bytes(31)+b'\x0a'+bytes(range(32))+b'\x1b'
    return (sig+nonce.to_bytes(8,'big')+bytes([vault])+(bytes(range(20)) if vault==1 else b'')
            +bytes([front,expiry])+(bytes(range(8)) if expiry==1 else b'')+bytes([kind])+body)


def bundle(*rows,header=None):
    if header is None:
        header = bytes([0x90+len(rows)])+bytes(map(len,rows))
    return (len(header).to_bytes(4,'big')+header+b''.join(rows)+bytes(range(8))
            +bytes(range(64))+b'\x1b')


if __name__ == '__main__':
    run = Mempool(load_image())
    for raw in (b'',bundle(span()),bundle(span(1,1,1,1),span(2)),bundle(span(3))):
        t = run.fixture(raw)
        print(t[:3],bytes.fromhex(t[3]) if t[3]!='-' else '-',t[4:])
