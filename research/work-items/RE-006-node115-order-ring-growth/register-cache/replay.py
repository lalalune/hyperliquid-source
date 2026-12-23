"""Carry the registration cache into an empty flat range in the same owner."""
import hashlib
import struct
import subprocess
import sys
import capstone
import book_insert_ring_115 as b


class Trace(b.Harness):
    def on_level(self, m):
        # An empty post-maintenance flat map for the subsequent lookup.
        for i, value in enumerate((0, 8, 0, 0)):
            self.word(b.LEVEL + 0x50 + 8*i, value)
        self.before = m.memory.bytes_at(b.LEVEL + 0x20, 48)

    def on_insert(self, m):
        super().on_insert(m)
        if self.case.kind != 1:
            assert m.regs[b.R9] == b.LEVEL
            assert m.regs[b.RSI] != b.ORDER
            m.memory.put_bytes(m.regs[b.RSI], bytes(0x110))
            self.word(b.LEVEL + 0x20, post)
            self.word(b.LEVEL + 0x28, payload)


image = b.load_image()
print('RE-006 #3915', b.SHA256, sys.version.split()[0], capstone.__version__)
trace = Trace(image)
trace.machine.real = {b.DERIVE, b.NEXT, 0x57f2e20}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
data = bytearray()
tags = [0,1,2,255,256,257,1<<63,(1<<64)-1]
for twin, owner in enumerate(b.OWNERS):
    va = owner['owner']
    assert image.exact_fde(va) == (va, va+663)
    offset = image.offset(va)
    body = image.blob[offset:offset+663]
    print('FDE', hex(va), hex(va+663), hex(offset), hashlib.sha256(body).hexdigest())
    ops = {i.address-va: i for i in md.disasm(body, va)}
    for at,i in ops.items():
        if 0x9e <= at <= 0xa7 or 0x108 <= at <= 0x173 or 0x247 <= at <= 0x258:
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or '-')
    assert ops[0x141].op_str == hex(owner['insert'])
    for kind in (0,2,257,0x80000001,0xffffffff):
        for pre in tags:
            for post in tags:
                for result in (0,1<<63,(1<<64)-1):
                    payload = 0xabcdef0123456789
                    c = b.Case(twin=twin, kind=kind, cap=3, length=1, head=2,
                               flag=pre, cached=77, result=result, seed=kind%239)
                    out = trace.run(c)
                    assert [e[0] for e in out['events']] == ['key','lookup','insert']
                    insert = out['events'][-1]
                    assert insert[2] == b.order_for(c)
                    assert trace.machine.memory.bytes_at(b.ORDER,0x110) == insert[2]
                    assert out['ring'] == b''.join(b.ring_slot(i) for i in range(3))
                    data.extend(insert[2] + trace.before)
                    data.extend(struct.pack('<5Q', insert[-2], post, payload, result, out['ret']))
                    data.extend(out['level'])
                    flag, cached = struct.unpack_from('<QQ', out['level'])
                    follow = trace.run(c.patched(kind=1, flag=flag, cached=cached))
                    args, = [e[-2:] for e in follow['events'] if e[0]=='insert']
                    data.extend(struct.pack('<QQ', *args))
size = 0x110+152
assert len(data) == size*1920
print('paired cases',len(data)//size, 'SHA256',hashlib.sha256(data).hexdigest())
subprocess.run([sys.argv[1]],input=data,check=True)
for at in (48,80,88,89,96,136,144):
    bad = data.copy()
    bad[0x110+at] ^= 1
    result = subprocess.run([sys.argv[1]],input=bad,capture_output=True)
    assert result.returncode == 101 and b'assertion' in result.stderr
    print('rejected corruption at order end +',at)
print('PASS')
# Post tag 0x100 with low byte zero, the first high-byte witness.
bad = data.copy()
bad[12*size+0x110+89] = 1
assert struct.unpack_from('<Q',data,12*size+0x110+56)[0] == 256
result = subprocess.run([sys.argv[1]],input=bad,capture_output=True)
assert result.returncode == 101 and b'assertion' in result.stderr
print('rejected byte-only store for post tag 0x100')
