"""Static #115 differential. Run from repository root with python3 -B."""
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-006-node115-whole-match-call'))
import replay as r

x = r.x
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE = 0x58e74c0
TWIN = 0x58e8970
MAX = (1 << 64) - 1
image = x.load_image(expected=SHA)
print(HERE.name, SHA)
for entry, site in [(BASE, 0x555e914), (TWIN, 0x555e0e5)]:
    assert image.exact_fde(entry) == (entry, entry + 5288)
    off = image.offset(site)
    assert image.blob[off-2:off+1] == bytes.fromhex('31 f6 e8')
    assert site + 5 + int.from_bytes(image.blob[off+1:off+5], 'little', signed=True) == entry
    print(f'{site:#x} mode=0 -> [{entry:#x},{entry+5288:#x})')


class Stop(Exception):
    pass


class Probe(r.World):
    audit = False

    def step(self, row):
        if not self.audit:
            return super().step(row)
        pc = row.va - self.delta
        reg = self.regs
        emit = self.trace.append
        if pc == 0x58e7515:
            emit(f'bbo={reg[x.RAX]}/{reg[x.RCX]}')
        elif pc == 0x58e893b:
            assert reg[x.RDI] == 0x43f060
            raise Stop('cross')
        elif pc == 0x58e85c8:
            assert reg[x.R8] == 0x64a3508
            raise Stop('negative')
        elif pc in (0x58e8206, 0x58e8466):
            emit(self.names[reg[x.RDX]])
        elif pc in (0x58e8235, 0x58e8495):
            emit('@' + str(self.q(reg[x.RAX] + 0xf0)))
        elif pc in (0x58e825a, 0x58e84ba, 0x58e8290, 0x58e84f0):
            emit('+' + str(reg[x.RAX]))
        elif pc in (0x58e8279, 0x58e84d9):
            assert (reg[x.RDI], reg[x.RSI]) == (0, 0x64a34d8)
            emit('overflow')
            self.stub(lambda c: None)
            return row.next
        elif row.va == 0x518f807:
            raise Stop("cached-negative")
        elif row.va == 0x518f7c0:
            emit("~"+str(self.q(reg[x.RCX]+0xf0)))
        elif row.va == 0x518f240:
            side = reg[x.RDX]
            key = reg[x.RCX]
            px = (-key if side == 0 else key) & MAX
            assert self.names[reg[x.RDI]] == f'L{side}:{px}'
            emit(f'check{side}:{px}')
        return super().step(row)

    def check(self, entry, mode):
        self.delta = entry - BASE
        self.trace = []
        self.audit = True
        try:
            self.call(entry, [self.B, mode])
        except Stop as stop:
            self.trace.append(str(stop))
        else:
            self.trace.append('return')
        finally:
            self.audit = False
        return ' '.join(self.trace)


w = Probe(image)
for callback in (0x5b5bde0, 0x5b5bc90):
    w.calls[callback] = lambda c: c.trace.append('parallel')
    w.real.stubs.add(callback)
users = [r.USERS[u] for u in 'AB']
w.build(users)
commands = ['reset']
cases = []
owners = {}


def place(side, price, size):
    oid = w.q(w.S + 0x38)
    w.place(users[side], side, price, size)
    owners[oid] = side
    commands.append(f'place {oid} {side} {price} {size}')


def case(name, *changes, mode=1):
    commands.append('snapshot')
    halves = [w.level_rows(w.B + off) for off in (0xa8, 0xc8)]
    slab, n = w.q(w.B + 0x88), w.q(w.B + 0x90)
    slots = [slab + j*0x110 for j in range(n)]
    live = {w.q(a+0xf0): a for a in slots if w.u(a, 4) != 2}
    assert live.keys() == owners.keys()
    undo = []

    def put(at, value):
        undo.append((at, w.q(at)))
        w.words(at, value)

    w.names = {addr: f'L{side}:{abs(k)}' for side, half in enumerate(halves) for k, addr in half}
    for op, index, value in changes:
        commands.append(f'{op} {index} {value}')
        if op == 'key':
            k, addr = halves[index][0]
            assert w.s(addr-8) == k
            put(addr-8, value if index else (-value & MAX))
            w.names[addr] = f'L{index}:{value}'
        elif op == 'cursor':
            put(halves[index][0][1]+0x28, (live[value]-slab)//0x110)
        elif op == 'head':
            put(halves[index][0][1]+8, n)
        elif op == 'cut':
            put(live[index]+0x18, n)
        elif op == 'vacant':
            put(live[index], 2)
        else:
            put(live[index]+{'size':0xe0, 'price':0xb0}[op], value)
    commands.append(f'run {mode}')
    first = w.check(BASE, mode)
    second = w.check(TWIN, mode)
    assert first == second, (name, first, second)
    cases.append((name, first))
    for address, old in reversed(undo):
        w.words(address, old)


case('empty')
place(0, 49999, 500)
case('bid-only')
place(1, 50000, 600)
case('spread-one')
case('locked', ('key', 1, 49999))
case('inverted', ('key', 1, 49998))
case('disabled-locked', ('key', 1, 49999), mode=0)
case('zero-ask', ('key', 1, 0))
case('zero-bid', ('key', 0, 0))
place(0, 49999, 700)
place(1, 50000, 800)
place(0, 49999, 900)
place(1, 50000, 1000)
place(0, 49998, 1100)
place(1, 50001, 1200)
case('ties', mode=0xffffffff)
case('signed-max', ('price', 102, MAX >> 1))
case('bid-negative', ('price', 102, 1 << 63))
case('ask-negative', ('price', 105, MAX))
case('exact-max', ('size', 100, MAX-1600))
case('bid-overflows', ('size', 100, MAX-699))
case('ask-overflows', ('size', 101, MAX))
case('vacant-next', ('vacant', 102, 0), ('price', 104, MAX))
case('bad-head', ('head', 1, 0), ('price', 101, MAX))
case('late-cursor', ('cursor', 0, 104))
case('cursor-only', ('cursor', 0, 104), ('cut', 100, 0), ('price', 104, MAX))
case('bad-next', ('cut', 100, 0), ('price', 102, MAX))
w.cancel(users[owners.pop(102)], 102)
commands.append('cancel 102')
case('unlinked')
place(0, 49999, 1300)
case('rest-again')
out = subprocess.run(['work/audit-build/debug/audit'], input='\n'.join(commands)+'\n',
                     text=True, stdout=subprocess.PIPE, check=True).stdout.splitlines()
for (name, actual), rust in zip(cases, out, strict=True):
    assert actual == rust, (name, actual, rust)
    print(name, actual)
print(f'{len(cases)} traces x 2 copies agree with Rust')

# Flip just one condition in the decoder input. No ELF or shared cache edits.
for site, offset, old, new in [(0x58e7526, 1, 0x84, 0x85), (0x58e822c, 1, 0x84, 0x85)]:
    assert w.read_code(site, 2)[offset] == old
    original = w.cache.pop(site)
    w.patches[site+offset] = new
    try:
        corrupted = w.check(BASE, 1)
        assert corrupted != out[-1]
        print(f'rejected {site+offset:#x} {old:02x}->{new:02x}', corrupted)
    finally:
        del w.patches[site+offset]
        w.cache[site] = original
assert w.check(BASE, 1) == out[-1]
