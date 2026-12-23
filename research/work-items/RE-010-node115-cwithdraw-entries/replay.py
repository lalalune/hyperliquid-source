"""Compare Rust and the three independently decoded arm-61 FDEs and collectors."""
import collections
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / 'tools'), str(HERE.with_name('RE-010-node115-validator-l1-vote-entry'))]
import x86_115 as x
from byte_progress import require, digest
import verify as build

MAX = (1 << 64) - 1
BASE = x.HEAP_BASE
USER, OUT, BUFFER = BASE + 0x5000, BASE + 0x5100, BASE + 0x5200
KEY = b'\x73' * 20
TIME = struct.pack('<III', 0xf6401a, 45678, 7654321)
# Entry, collector, cursor, count helper, unused-error cleanup, overflow location.
PATHS = {
    'central': (0x2c697a0, 0x235a050, 0x294ceb0, 0x2c58c70, 0x2c94f00, 0x643b3e0),
    'timed': (0x55f52d0, 0x5b7a610, 0x543ffc0, 0x5b05e00, 0x5630000, 0x64b6618),
    'recording': (0x55f56a0, 0x5b9c890, 0x543ef80, 0x5b05740, 0x5630000, 0x64b6618),
}
PRICES = (0x457d00, 0x457b00, 0x457f00, 0x457d00)


def fixtures(image):
    for chain in range(4):
        prices = [struct.unpack_from('<Q', image.blob, image.offset(a) + 8 * chain)[0] for a in PRICES]
        limits = [MAX // p for p in prices]
        for amount in (0, 1):
            yield [0, 5, chain, amount, 0x1a2, *limits, *prices]
        yield [1, 5, chain, 0, 0x1a2, *limits, *prices]
        cases = [[0] * 4, [1, 2, 3, 4], limits, [limits[0], 1, 0, 1]]
        for i in range(4):
            for n in (limits[i]-1, limits[i], limits[i]+1):
                cases.append([n if j == i else limits[j] for j in range(4)])
        for counts in cases:
            for tag in (0x1a2, 0x141, 0x142, 0x143):
                for amount, token in [(1, 0), (0xccccccccccccccb, 37)]:
                    yield [1, token, chain, amount, tag, *counts, *prices]


def machine(image, role):
    _, collector, cursor, count, drop, location = PATHS[role]
    delta = 0xb70 if role == 'recording' else 0
    m = x.Machine(image)
    mem = m.memory
    m.real = {collector, cursor, 0x29ec3c0, 0x5630000, drop}
    for i in range(4):
        slot = 0x64ab8b0 + 8*i
        mem.statics[slot] = image.relative()[slot]
        require(mem.statics[slot] == PRICES[i], 'price reference')
    require(image.location(location, image.relative()) == ('l1/src/qtys/mod.rs', 835, 1), 'carry location')

    def units(cpu):
        i = cpu.regs[x.RDI]
        require(i < 4 and cpu.regs[x.RSI] == BASE and cpu.regs[x.RCX] == 0
                and mem.bytes_at(cpu.regs[x.RDX], 20) == KEY, 'category inputs')
        cpu.events.append(str(i))
        cpu.regs[x.RAX] = cpu.counts[i]

    def allocate(cpu):
        require(cpu.regs[x.RDI] == 32 and not cpu.live, 'allocate four words')
        cpu.live = True
        cpu.regs[x.RAX] = BUFFER

    def release(cpu):
        require(cpu.live and [cpu.regs[r] for r in (x.RDI, x.RSI, x.RDX)] == [BUFFER, 32, 0], 'release')
        cpu.live = False

    def report(cpu):
        require(cpu.live and cpu.regs[x.RDI] == 0 and cpu.regs[x.RSI] == location, 'carry')
        cpu.events.append('!')

    def enqueue(cpu):
        dst, state, chain, user, amount, required = [cpu.regs[r] for r in (x.RDI, x.RSI, x.RDX, x.RCX, x.R8, x.R9)]
        now = mem.read(cpu.regs[x.RSP], 8)
        require(not cpu.live and state == BASE + 0xd88 + delta and mem.bytes_at(now, 12) == TIME
                and mem.bytes_at(user, 20) == KEY, 'queue inputs or lifetime')
        cpu.events.append(f'q{chain},{amount},{required}')
        mem.put_bytes(dst, struct.pack('<H', cpu.reply) + bytes(range(2,112)))
        cpu.regs[x.RAX] = dst

    def record(cpu):
        require(role == 'recording' and cpu.regs[x.RDI] == BASE + 0x7c0, 'log')
        event = mem.bytes_at(cpu.regs[x.RSI], 54)
        amount, token, state, meta, user, chain, flag = struct.unpack('<QQQQ20sBB', event)
        require((state, meta, user, flag) == (BASE, BASE+0x90, KEY, 0), 'record capture')
        cpu.events.append(f'e{chain},{amount},{token}')

    m.calls = {count: units}
    for slot, hook in [(0x64df480, allocate), (0x64df4a0, release), (0x64e4ea8, report),
                       (0x64e7ea0, enqueue), (0x64ebc50, record)]:
        mem.statics[slot] = image.relative()[slot]
        m.slots[mem.statics[slot]] = hook
    return m


def interpret(m, role, case):
    has, token, chain, amount, m.reply = case[:5]
    m.counts, m.events, m.live = case[5:9], [], False
    mem = m.memory
    mem.reset(0x5300)
    mem.put_bytes(USER, KEY)
    mem.put_bytes(BASE + 0x60, TIME)
    mem.put_bytes(BASE + 0x80, struct.pack('<QQ', has, token))
    mem.write(BASE + (0x170a if role == 'recording' else 0xb9a), 1, chain)
    m.run(PATHS[role][0], {x.RDI: OUT, x.RSI: BASE, x.RDX: USER, x.RCX: amount})
    require(not m.live and m.regs[x.RAX] == OUT, 'return or leaked array')
    tag = mem.read(OUT, 2)
    if tag in (0x141, 0x142, 0x143):
        require(mem.bytes_at(OUT+2, 110) == bytes(range(2,112)), 'lost error payload')
    return f"{tag:x}:{''.join(m.events)}"


def main():
    image = x.load_image()
    print(HERE.name, digest(image.blob))
    require(digest(image.blob) == build.SHA, 'node #115')
    cases = list(fixtures(image))
    deps = build.dependencies()
    inputs = ''.join(' '.join(map(str, c)) + '\n' for c in cases)
    for role in PATHS:
        m = machine(image, role)
        actual = [interpret(m, role, c) for c in cases]
        with tempfile.TemporaryDirectory(dir=ROOT/'work') as folder:
            exe = Path(folder) / 'fixture'
            subprocess.run(['rustc', '+1.95.0', *deps, 'withdraw.rs', '--edition=2021', '-O',
                            '-Coverflow-checks=yes', '--cfg', 'replay', '--cfg', role, '-o', exe],
                           cwd=HERE, check=True)
            rust = subprocess.check_output([exe], input=inputs, text=True).splitlines()
        for case, got, want in zip(cases, rust, actual, strict=True):
            require(got == want, f'{role} {case}: {got} != {want}')
        counts = collections.Counter(r.split(':')[0] for r in actual)
        require(set(counts) == {'10a','31','c5','141','142','143','1a2'}, 'all exits')
        require(any(r.startswith('c5:0123') for r in actual) and any('!!!' in r for r in actual), 'late product and carries')
        print(role, len(cases), dict(counts), 'recorded', sum('e' in r for r in actual),
              'trace sha256', digest(('\n'.join(actual)+'\n').encode()))
        for prefix in ('10a:', '31:', 'c5:0123', '1a2:0123!!!q', '142:0123!!!q'):
            print(' ', next(v for v in actual if v.startswith(prefix)))


if __name__ == '__main__':
    main()
