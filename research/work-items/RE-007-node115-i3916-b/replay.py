"""Static #115 activation -> best pair -> risk gate -> rejection record."""
import itertools
import pathlib
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-007-i3916-risk-price-band-gate'))
import emulate as gate
import x86_115 as x

# caller bounds, slice, best reader, gate call, allow, deny, stop before cleanup, mode offset
PATHS = [
    (0x23e0ef0, 0x23e33aa, 0x23e1aa6, 0x22f6af0, 0x23e1b3b, 0x23e1b49, 0x23e1c5c, 0x23e1caf, 0xb9a),
    (0x58ef750, 0x58f1c1f, 0x58f049f, 0x50eb690, 0x58f053a, 0x58f0548, 0x58f05ed, 0x58f0644, 0x170a),
    (0x58f1c20, 0x58f40ef, 0x58f296f, 0x50eb690, 0x58f2a0a, 0x58f2a18, 0x58f2abd, 0x58f2b14, 0xb9a),
]


def observe(emu, path, case):
    lo, hi, start, reader, call, allow, deny, stop, mode = path
    side, limit, bid, ask, timed, sec, ns = case
    m = emu.m
    mem = m.memory
    legacy = reader == 0x22f6af0
    now = (gate.DAY0, sec, ns)

    def enter(entry, args):
        assert entry == gate.GATE
        sp = x.STACK_TOP - 0x2000
        book, exchange, out = map(emu.alloc, (0x120, 0x1800, 64))
        emu.put(book+0x110, '<Q', 1)
        for i, key in enumerate((-bid, ask)):
            ring = emu.alloc(272)
            emu.put(ring+136, '<q', key)
            emu.put(book+0xa8+32*i, '<QQQQ', 2, ring, 1, int(key != 0))
        emu.put(exchange+0x60, '<III', *now)
        mem.write(exchange+mode, 1, 1)
        m.regs = [x.POISON]*16
        r = m.regs
        r[x.RSP] = sp
        if legacy:
            r[x.R13], r[x.R14], r[x.RBP] = book, limit, side
            slots = (0x48, 0x20, 0x68, 0x40, 0x70)
        else:
            r[x.R8], r[x.RBX], r[x.R13], r[x.R12] = book, limit, side, exchange
            slots = (0x20, 0x18, 0xa8, 0x70, 0xb0)
        for off, val in zip(slots, (exchange if legacy else book, args[x.RDI], out, 12345)):
            mem.write(sp+off, 8, val)
        mem.put_bytes(sp+slots[-1], bytes(range(20)))
        pc = start
        trace = []
        for _ in range(4000):
            if pc in (reader, call, gate.GATE, 0x38bb170, deny, allow, stop):
                trace.append(pc)
            if pc == gate.GATE:
                price = r[x.R8]
                assert (r[x.RDI], r[x.RSI], r[x.RDX], r[x.RCX]) == (args[x.RDI], 1, 1, side)
                assert r[x.R9] == sp + (0x390 if legacy else 0x380)
                if not m.patches:
                    assert mem.bytes_at(r[x.R9], 12) == mem.bytes_at(args[x.R9], 12)
            if pc in (allow, stop):
                assert trace == [reader, call, gate.GATE, 0x38bb170] + ([allow] if pc == allow else [deny, stop])
                assert r[x.RSP] == sp
                if pc == allow:
                    return f'{price} allow'
                tag, actual, ptr, length, oid = (mem.read(out+i, 8) for i in range(0, 40, 8))
                assert (tag, actual, oid) == (2**63+1, price, 12345)
                assert mem.bytes_at(out+40, 21) == bytes(range(20))+bytes([side])
                assert length in (3, 5)
                return f'{price} {mem.bytes_at(ptr, length).decode()}'
            if pc not in m.cache:
                m.cache[pc] = x.decode(m.read_code, pc)
            pc = m.step(m.cache[pc])
        raise AssertionError('slice step limit')

    # Reuse the prior packet's fixture constructor, replacing only its entry point.
    results = []
    def run(entry, args):
        results.append(enter(entry, args))
        return 1
    m.run = run
    assert emu.run(gate.base(local=1, side=side, timed_px=timed, now=now, normal=0.25)) == 'allow'
    return results[0]


image = x.load_image()
assert image.relative()[0x64e5a70] == gate.GATE
assert image.fde(gate.GATE) == (gate.GATE, 0x44895ee)
emu = gate.Emu(image)
emu.m.real |= {0x22f6af0, 0x50eb690}
cases = []
for side, limit, other in [(0, 150, [0, 125, 126, 150, 151]), (1, 50, [0, 75, 74, 50, 49])]:
    for opposite, stamp in itertools.product(other, [(0, 59, 0), (100, 59, 0),
                                                    (120 if not side else 80, 60, 0),
                                                    (120 if not side else 80, 60, 1)]):
        bid, ask = (opposite, 160) if side else (40, opposite)
        cases.append((side, limit, bid, ask, *stamp))
with tempfile.TemporaryDirectory(dir='work') as tmp:
    exe = tmp+'/model'
    subprocess.run(['rustc', '+1.95.0', '--edition=2021', '-O', HERE/'model.rs', '-o', exe], check=True)
    inputs = ''.join(' '.join(map(str, row))+'\n' for row in cases)
    expected = subprocess.check_output([exe], text=True, input=inputs).splitlines()
assert len(expected) == len(cases)
print(x.SHA256, 'slot 0x64e5a70 ->', hex(gate.GATE))
print('side limit bid ask timed seconds nanos | Rust | #115 by caller in header order')
observed = []
for path in PATHS:
    lo, hi, start, reader, call, allow, deny, stop, mode = path
    assert image.fde(start) == image.fde(stop) == (lo, hi)
    assert image.fde(reader) == (reader, reader+600)
    observed.append([observe(emu, path, c) for c in cases])
    print(f'{lo:#x}..{hi:#x} start={start:#x} reader={reader:#x} call={call:#x} allow={allow:#x} deny={deny:#x} stop={stop:#x}')
for c, want, *actual in zip(cases, expected, *observed):
    print(*c, '|', want, '|', ' | '.join(actual))
    assert actual == [want]*3
print('PASS', len(cases)*3, 'comparisons')
for va, old, new, label in [(0x58f04ba, 1, 0, 'same side'),
                             (0x58f0511, 0x68, 0x64, 'wrong nanos'),
                             (0x58f04d2, 0x95, 0x94, 'invert distinct'),
                             (0x58f0543, 0x84, 0x85, 'reverse refusal')]:
    assert emu.m.read_code(va, 1)[0] == old
    mutant = gate.Emu(image, patches={va: new})
    mutant.m.real |= {0x50eb690}
    failures = []
    for c, want in zip(cases, expected):
        got = observe(mutant, PATHS[1], c)
        if got != want:
            failures.append((c, want, got))
    assert failures
    print(f'{label} {va:#x} {old:02x}->{new:02x}: {len(failures)} differences, first', failures[0])
