"""Read synthetic Rust traces and statically interpret four node #115 FDEs."""
from hashlib import sha256
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import emulate as e
from emulate import X


def check(actual, expected):
    if actual != expected:
        raise ValueError((actual, expected))


class AllocationError(Exception):
    pass


class Reader(e.Emulator):
    def __init__(self, image, patches=None, fail=False):
        super().__init__(image, patches)
        self.fail = fail
        del self.m.calls[e.GROW]
        self.m.real |= {e.GROW, 0x231dc90}
        for slot, dest, handler in [(0x64df588, 0x635a7a0, self.resize),
                                    (0x64df498, 0x141e264, self.error)]:
            check(image.relative()[slot], dest)
            self.m.memory.statics[slot] = dest
            self.m.slots[dest] = handler

    def reset(self):
        super().reset()
        self.sizes = {}
        self.moves = []

    def _alloc(self, m):
        super()._alloc(m)
        self.sizes[m.regs[X.RAX]] = m.regs[X.RDI]

    def resize(self, m):
        old, size = m.regs[X.RDI], m.regs[X.RSI]
        before = self.sizes[old]
        self.moves.append((before, size))
        if self.fail:
            m.regs[X.RAX] = 0
            return
        new = self._bump(size)
        m.memory.copy(new, old, min(before, size))
        del self.sizes[old]
        self.sizes[new] = size
        m.regs[X.RAX] = new

    def error(self, m):
        raise AllocationError(m.regs[X.RDI], m.regs[X.RSI])

    def observe(self, mode, n):
        records = [dict(relationship=e.RELATIONSHIPS[i % 4], tvl=i + 0.5,
                        create_time_millis=e.U64_MAX-i, vault=bytes([i])*20,
                        leader=bytes(19)+bytes([i % 2]), closed=i % 2) for i in range(n)]
        cutoff = {'all':0, 'inclusive':e.U64_MAX-8, 'leader':e.U64_MAX}[mode]
        ids = self.select(records, (int(mode == 'leader'), bytes(20)), cutoff)
        cap = self.m.memory.read(e.OUT, 8)
        if ids:
            check(self.sizes[self.m.memory.read(e.OUT+8, 8)], cap * e.RECORD)
        return ' '.join(map(str, [mode, n, cap, *ids]))


def layout_limit(image):
    # Synthetic RawVec metadata only. A failed realloc never reads the pointer.
    last = ((1 << 63) - 8) // (2 * e.RECORD)
    for cap in (last, last + 1):
        reader = Reader(image, fail=True)
        m = reader.m
        m.memory.write(e.OUT, 8, cap)
        m.memory.write(e.OUT+8, 8, e.ARENA)
        reader.sizes[e.ARENA] = cap * e.RECORD
        try:
            m.run(e.GROW, {X.RDI:e.OUT, X.RSI:cap, X.RDX:1, X.RCX:8, X.R8:e.RECORD})
        except AllocationError as err:
            if cap == last:
                check(err.args, (8, cap * 240))
                check(reader.moves, [(cap * 120, cap * 240)])
            else:
                check(err.args[0], 0)  # size is unspecified on capacity overflow
                check(reader.moves, [])
            print('old capacity', cap, 'realloc', reader.moves, 'error alignment', err.args[0])
        else:
            raise ValueError('unexpected success')


def run(rows):
    blob = Path('artifacts/node/115/hl-node').read_bytes()
    digest = sha256(blob).hexdigest()
    check(digest, 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301')
    print(digest)
    image = X.Image(blob)
    for va, size in [(e.COLLECT,792), (e.NEXT,542), (e.GROW,142), (0x231dc90,233)]:
        check(image.exact_fde(va), (va, va+size))
        off = image.offset(va)
        print(hex(va), size, sha256(blob[off:off+size]).hexdigest())
    reader = Reader(image)
    expected = []
    for mode in ('all', 'inclusive', 'leader'):
        for n in range(36):
            expected.append(reader.observe(mode, n))
            if n == 35:
                print(mode, 'realloc', reader.moves)
    check(rows, expected)
    print(len(rows), 'ordered traces and capacities agree')
    for addr, old, new, index in [(0x294efb5,0x73,0x77,36+9), (0x231e075,0x36,0x76,5)]:
        check(blob[image.offset(addr)], old)
        mode, n, *_ = rows[index].split()
        observed = Reader(image, {addr:new}).observe(mode, int(n))
        check(observed != rows[index], True)
        print('rejected', hex(addr), hex(old), hex(new), repr(observed), 'vs', repr(rows[index]))
    layout_limit(image)
    failed = Reader(image, fail=True)
    try:
        failed.observe('all', 5)
    except AllocationError as err:
        check(err.args, (8,960))
        check(failed.moves, [(480,960)])
        print('null realloc reached handle_error', err.args)
    else:
        raise ValueError('missing allocation error')


if __name__ == '__main__':
    run(Path(sys.argv[1]).read_text(encoding="utf-8").splitlines())
