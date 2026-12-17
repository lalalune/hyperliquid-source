"""Static #115 Action parent -> governance body -> scalar writers."""
import sys
from pathlib import Path
from hashlib import sha256

sys.path.insert(0, str(Path(__file__).parent.parent/'gov-propose-inner'))
from probe import Trace, r, proposals

parent = 0x2bcbbf0
image = r.Image(Path('artifacts/node/115/hl-node').read_bytes())
assert sha256(image.data).hexdigest() == r.SHA256
print('target', r.SHA256)
ext = dict(r.fde_rows(image, [parent, 0x2407d40, 0x24119f0, r.sa_WS, r.sa_U64,
                              r.sa_UINT, r.sa_CHAIN, 0x245a590, r.sa_HU64, r.sa_TOHEX]).values())
for lo,hi in ext.items():
    print('fde',hex(lo),hex(hi),hi-lo,sha256(image.code(lo,hi-lo)).hexdigest())
for lo,hi in [(parent,0x2bcbc1a),(0x2bccae9,0x2bccb5c),(0x2bcbf3b,0x2bcbfae)]:
    print('code',hex(lo),image.code(lo,hi-lo).hex())
print('table',hex(0x6095dc+49*4),image.read(0x6095dc+49*4,8).hex())


class Parent(Trace):
    def run(self, start, limit):
        self.regs[2] = r.SER_AT
        return super().run(start,limit)

    def step(self, va):
        if va == parent+8:  # accumulator immediate form missing from evaluator
            ins = self.image.code(va,6)
            assert ins == bytes.fromhex('482d86000000')
            self.regs[0] = self.flags_sub(self.regs[0],int.from_bytes(ins[2:],'little'),64)
            return va+6
        return super().step(va)

    def transfer(self, target, call, va):
        if va == 0x2bcbc1a:
            assert not call
            self.arm = target
        if call and parent <= va < ext[parent]:
            assert target == self.case['body']
            ctx = self.regs[2]
            assert self.regs[6] == r.sa_ST_AT+8 and self.load(ctx+64,8)==r.SER_AT
            self.route = [hex(self.arm),hex(va-5),hex(target)]
            for pos in range(0,64,16):
                ptr,n = self.load(ctx+pos,8),self.load(ctx+pos+8,8)
                self.route.extend([hex(ptr),image.read(ptr,n).decode()])
        return super().transfer(target,call,va)


def records():
    for _,st,data,real in proposals():
        yield 0xb7,0x2407d40,st[:90],bytes(14)+data,real
    for k,n in enumerate([127,128,65535,65536,2**32,2**64-1]):
        st = bytearray(74)
        st[0] = k
        st[32:64] = bytes(i*k%256 for i in range(32))
        r.put(st,64,8,n)
        st[72:] = bytes([k%4,k%3])
        yield 0xb8,0x24119f0,st,b'',()


def run(stop=0, patch=None):
    m = Parent(image,patch)
    m.extents,m.trace,m.stop = ext,[],stop
    got = r.sa_run_case(m,c,parent)
    assert not got['panic'] and got['regs_ok'] and got['st_same'] and got['tail_clean']
    assert got['ret']==r.OUT_AT and got['ptr']==r.BUF_AT and not got['stubs']
    return got['out'],got['result'],m.trace,m.route


for tag,body,st,data,real in records():
    record = tag.to_bytes(8,'little')+st
    for mode in (0,1):
        c = dict(body=body,st=record.ljust(r.sa_ST_SIZE,b'\0'),strs=data.ljust(r.STR_SIZE,b'\0'),
                 tag=b'',variant=b'',tag_at=0,variant_at=0,map=mode,prefix=b'XYZ',
                 room=0,ser_tail=bytes(8),fault=None,real=real)
        wire,status,trace,route = run()
        assert status == r.sa_OK_TRIPLE.to_bytes(8,'little')+b'\x5a'*16
        print('route',*route)
        print('wire',mode,record.hex(),wire.hex(),hex(r.STR_AT),data.hex() or '-')
        for j,(va,n,arg) in enumerate(trace,1):
            prefix,error,calls,path = run(j)
            assert path==route and calls==trace[:j] and prefix==wire[:n]
            assert error==b''.join(x.to_bytes(8,'little') for x in (r.sa_ERR_TAG,*r.FAULT[:2]))
            print('stop',j,n,arg,error.hex())
    for at in ([0x2bccb2f,0x2bccb3d] if tag==183 else [0x2bcbf81,0x2bcbf8f]):
        old = image.code(at,1)[0]
        assert run(0,{at:old^1})[0] != wire
        print('detected',hex(at),old,old^1)
