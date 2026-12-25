"""Trace actual first-row reads. Model only allocation and release."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rpc-vector-length"))
from vector import X, rpc, trace, evidence, wide, maximum

callback = 0x5ab7f10
calls = {0x5ab7f1b: 0x4fbad90, 0x4fbadad: 0x4fb7760, 0x4fb778c: 0x5821020,
         0x5821033: 0x5821540, 0x5821066: 0x5821540, 0x58250eb: 0x5b4c550}
words = [0x582159e, 0x58215e1, 0x5821624, 0x5821663]
calls.update(dict.fromkeys(words, wide))
slots = {0x64df480: 0x6355830, 0x64df4a0: 0x635de30}
assert all(rpc.rel[s] == v for s, v in slots.items())
extra = {callback, *calls.values()}


def run(count, tail, limit, prior=0, patch=None):
    wire = b'\0\0\xfd'+count.to_bytes(8, 'little')+tail
    events = []
    pointer = X.HEAP_BASE+2048

    def setup(cpu, state):
        cpu.real.update(extra)
        cpu.memory.statics.update(slots)

        def allocate(m):
            events.append(('allocate', m.regs[X.RDI], m.memory.read(state+32, 8)))
            m.regs[X.RAX] = pointer

        def release(m):
            assert m.regs[X.RDI] == pointer and m.regs[X.RDX] == 0
            events.append(('release', m.regs[X.RSI], m.memory.read(state+32, 8)))

        cpu.slots[slots[0x64df480]] = allocate
        cpu.slots[slots[0x64df4a0]] = release
        step = cpu.step

        def observe(row):
            if row.va == 0x5825046:
                assert cpu.regs[X.R14] == callback and cpu.regs[X.RSI] == state
                events.append(('callback', callback, cpu.memory.read(state+32, 8)))
            if row.va in words or row.va == 0x58250eb:
                events.append(hex(row.va))
            return step(row)

        cpu.step = observe

    result = trace(wire, limit, prior, patch, setup)
    return f'{limit} {prior} {wire.hex()}', result, events


def check(count, tail, limit, nwords, expected, prior=0):
    row, result, events = run(count, tail, limit, prior)
    cap = 16*min(count, 65536)
    reserved = prior+16+count*16
    assert result == expected, (row, result, expected)
    assert events == [('allocate', cap, reserved), ('callback', callback, reserved-16),
                      *map(hex, (words*2)[:nwords]), '0x58250eb',
                      ('release', cap, result[1])], events
    rows.append(row)
    traces.append(' '.join(map(str, result)))
    print('events', len(rows), events)


rows, traces = [], []
for count in [1, 2, 65535, 65536, 65537, (1 << 60)-2]:
    base = 16*count
    check(count, b'\x55', base+16, 0, (1, base+32 if base+32 <= maximum else base, 2))
    if base+32 > maximum:
        continue
    for n in range(9):
        prefix = b'\xfd\x01\x02\x03\x04\x05\x06\x07\x08'*n
        cost = base + (32 if n < 4 else 64 if n < 8 else 65)
        check(count, prefix, cost, min(8, n+1), (0, cost, 0, 1))
        check(count, prefix+b'\xab', cost-1, n//4*4,
              (9*(n%4)+1, cost, 2))
        if n < 8:
            check(count, prefix+b'\xfc\x00', cost, n+1, (1, cost, 0, 3))
            check(count, prefix+b'\xff'+bytes(8), cost, n+1, (9, cost, 3, 2, 12))
    check(count, bytes(4), maximum, 4, (0, maximum, 2), maximum-base-32)

rpc.compare(rows, traces)


def verify_slot(op):
    slot = op.address+op.size+op.operands[0].mem.disp
    assert slot == (0x64df480 if op.address == 0x5824fd5 else 0x64df4a0)
    print('RELATIVE modeled', hex(slot), hex(slots[slot]))


def verify_direct(op):
    assert op.operands[0].imm == calls[op.address]


def verify_callback(op):
    assert op.op_str == 'r14'
    print('observed r14', hex(callback))


evidence(extra, dict.fromkeys(calls, verify_direct) | {
    0x5824fd5: verify_slot, 0x5825105: verify_slot, 0x5825046: verify_callback})
for site, old, new, count in [(0x5824fbc, 1, 2, 65537),
                              (0x5825039, 240, 241, 2),
                              (0x5825102, 4, 3, 1)]:
    assert rpc.img.blob[rpc.img.offset(site)] == old
    args = (count, b'', count*16+32)
    before = run(*args)
    after = run(*args, patch={site: new})
    assert before != after
    print('rejected', hex(site), old, new, before, after)
