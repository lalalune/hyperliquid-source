"""Static #115 reverse entry transition at the creation call site. MIT."""
import hashlib
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[4] / "tools"))
import x86_115 as x

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
T = x.HEAP_BASE
M, ROW, CTRL, NEW = T+72, T+512, T+4096, T+8192
H = (53 << 57) + 30
KEY, OWNER, OLD = (bytes(range(i, i+20)) for i in (1, 31, 61))


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def words(*values):
    return struct.pack('<'+'Q'*len(values), *values)


class Stop(Exception):
    pass


class Insert(x.Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.real = {0x47159b0, 0x3ece840}
        self.calls[0x4717440] = self.fixed_hash

    def fixed_hash(self, m):
        check((m.regs[x.RDI], m.regs[x.RSI]) == (3, 4), 'seeds')
        check(m.memory.bytes_at(m.regs[x.RDX], 20) == KEY, 'key')
        m.regs[x.RAX] = H

    def step(self, row):
        if row.va == 0x366aa68:
            self.regs[x.RSP] -= 0x108
            self.out = self.regs[x.RSP]+48
            self.memory.put_bytes(self.out-32, KEY)
            self.memory.put_bytes(self.out, b'?'*32)
        if row.va in (0x366aa89, 0x366ac25, 0x3ecebc1):
            raise Stop(row.va)
        return super().step(row)

    def case(self, flip=None, broken=False):
        m = self.memory
        m.reset(16384)
        key = bytearray(KEY)
        if flip is not None:
            key[flip] ^= 1
        # Two occupied buckets at 30,31. Next free wraps to 0.
        initial = words(H)+bytes(40)+words(H)+key+OLD
        header = words(4, ROW, 2, CTRL, 31, 26, 2, 3, 4)
        m.put_bytes(M, header)
        m.put_bytes(ROW, initial+b'!'*96)
        m.put_bytes(CTRL-256, b'!'*256)
        m.put_bytes(CTRL-256, words(2 if broken else 1, 0))
        ctrl = b'\xff'*30+b'55'+b'\xff'*16
        m.put_bytes(CTRL, ctrl)
        m.put_bytes(NEW, OWNER)
        try:
            self.run(0x366aa68, {x.R15:T, x.R14:NEW})
        except Stop as e:
            pc = e.args[0]
        else:
            raise ValueError('missing exit')
        slots = words(2 if broken else 1, 0)+b'!'*240
        rows = initial+b'!'*96
        result = b'?'*32
        if broken:
            check(pc == 0x3ecebc1 and (self.regs[x.RDI], self.regs[x.RSI]) == (2, 2), 'bounds')
        elif flip is None:
            check(pc == 0x366ac25, 'assertion edge')
            rows = initial[:-20]+OWNER+b'!'*96
            result = words(1)+b'\x01'+OLD+b'?'*3
        else:
            check(pc == 0x366aa89, 'forward edge')
            header = words(4, ROW, 3, CTRL, 31, 25, 3, 3, 4)
            rows = initial+words(H)+KEY+OWNER+b'!'*48
            slots = slots[:-8]+words(2)
            ctrl = b'5'+ctrl[1:32]+b'5'+ctrl[33:]
            result = words(2)+b'\0'+b'?'*23
        for addr, data, name in ((M,header,'header'), (ROW,rows,'rows'), (CTRL-256,slots,'buckets'),
                                 (CTRL,ctrl,'controls'), (self.out,result,'return'), (NEW,OWNER,'owner')):
            check(m.bytes_at(addr,len(data)) == data, name)
        print(f'flip={flip} broken={broken} exit={pc:#x} output={result.hex()} rows={hashlib.sha256(rows).hexdigest()}', flush=True)


if __name__ == '__main__':
    image = x.load_image(expected=SHA)
    print(SHA, sys.version.split()[0], flush=True)
    for va in (0x366a620,0x47159b0,0x3ece840):
        a,b = image.exact_fde(va)
        print(hex(a),hex(b),hashlib.sha256(image.blob[image.offset(a):image.offset(a)+b-a]).hexdigest(), flush=True)
    rig = Insert(image)
    rig.case()
    for i in range(20):
        rig.case(i)
    rig.case(broken=True)
    print('visited', ' '.join(hex(a) for a in sorted(rig.seen)), flush=True)
    for address, before, after, flip, reason in [
        (0x3ece8fc, 4, 3, None, 'assertion edge'),
        (0x3eceb56, 28, 27, None, 'rows'),
        (0x3eceb3e, 25, 24, None, 'return'),
        (0x3eceb60, 1, 0, None, 'assertion edge'),
        (0x3eceae9, 4, 3, 19, 'rows'),
        (0x3eceb15, 44, 43, 19, 'rows'),
        (0x3ecea02, 16, 15, 19, 'controls'),
        (0x366aa81, 56, 57, None, 'assertion edge'),
    ]:
        check(rig.read_code(address,1)[0] == before, 'mutation anchor')
        try:
            Insert(image, {address:after}).case(flip)
        except ValueError as exc:
            check(str(exc) == reason, str(exc))
            print(f'rejected {address:#x} {before:02x}->{after:02x} {reason}', flush=True)
        else:
            raise ValueError('mutation survived')
