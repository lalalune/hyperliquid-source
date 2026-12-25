# SPDX-License-Identifier: MIT
"""Static instruction interpretation. Only the locally built Rust model runs natively."""
import struct
import subprocess

import x86_115 as x

START, OUT = 0x5b82340, x.HEAP_BASE + 0x8000
ROWS, STRINGS = x.HEAP_BASE, x.HEAP_BASE + 0x2000
SP = x.STACK_TOP - 0x2000
MAX = (2**63 - 1) // 40


class Stop(Exception):
    pass


def simulate(image, caller, items, count=None, patch=None):
    vm = x.Machine(image, patches=patch)
    m = vm.memory
    m.reset()
    events = []
    for slot in (0x64df480, 0x64df498, 0x64df4a0):
        m.statics[slot] = int(image.slots[slot], 16)

    def alloc(cpu):
        events.append(['alloc', cpu.regs[x.RDI]])
        cpu.regs[x.RAX] = OUT if count is None else 0

    def free(cpu):
        events.append(['free', cpu.regs[x.RDI], cpu.regs[x.RSI], cpu.regs[x.RDX]])

    def fail(cpu):
        events.append(['error', cpu.regs[x.RDI], cpu.regs[x.RSI]])
        raise Stop

    vm.slots = {0x6355830: alloc, 0x635de30: free, 0x141e264: fail}
    descs = []
    for i, (key, size) in enumerate(items):
        ptr = STRINGS + 256*i if size else 1
        if size:
            m.put_bytes(ptr, b's' * size)
        descs.append((size, ptr, size))
        if i < len(items)-1:
            m.put_bytes(ROWS + 32*i, struct.pack('<4Q', key, *descs[-1]))

    # Enter immediately before the real caller builds its 72-byte iterator.
    n = len(items)-1 if count is None else count-1
    buf = ROWS if n else 8
    cap = n + 3 if n and count is None else n
    vm.regs[x.RSP], vm.regs[x.R14], vm.regs[x.RAX] = SP, n, cap
    vm.regs[x.R15], ptr, length = descs[-1]
    for off, val in [(0x50, buf), (0x60, ptr), (0x68, length), (0xf8, items[-1][0])]:
        m.write(SP + off, 8, val)
    pc = caller + 0x9ce
    while pc < caller + 0xa4e:
        row = x.decode(vm.read_code, pc)
        assert row.op not in ('call', 'calli', 'jcc', 'jmp')
        pc = vm.step(row)
    call = x.decode(vm.read_code, pc)
    assert pc == caller+0xa4e and call.op == 'call' and call.target == START
    dest, src = vm.regs[x.RDI], vm.regs[x.RSI]
    assert (dest, src) == (SP+0x178, SP+0x100)
    header = struct.unpack('<9Q', m.bytes_at(src, 72))
    assert header == (items[-1][0], 0x3ff0000000000000, *descs[-1], buf, buf, cap, buf+n*32)
    try:
        ret = vm.run(START, {x.RDI: dest, x.RSI: src})
    except Stop:
        assert count is not None
        return events
    assert count is None and ret == dest
    assert events == [['alloc', 40*(n+1)]] + ([['free', buf, 32*cap, 0]] if n else [])
    capacity, data, used = struct.unpack('<3Q', m.bytes_at(dest, 24))
    assert (capacity, data, used) == (n+1, OUT, n+1)
    assert m.bytes_at(OUT-8, 8) == m.bytes_at(OUT+40*used, 8) == b'\xa5'*8
    rust_view = [capacity, used]
    for i in range(used):
        k, bits, c, p, length = struct.unpack('<5Q', m.bytes_at(data+40*i, 40))
        assert (c, p, length) == descs[i]
        rust_view.extend([k, bits, c, length])
    return dict(caller=caller, header=header, events=events, steps=vm.steps,
                vec_and_rows=rust_view, raw=m.bytes_at(OUT, 40*used).hex())


def compare(image, model):
    inputs = [[(0, 0)], [(2**64-1, 17)], [(9, 1), (7, 0)],
              [(9, 31), (0, 0), (2**64-1, 32), (2, 1)],
              [(i*13, i*7 % 33) for i in reversed(range(17))]]
    lines = [' '.join(f'{k} {s}' for k, s in row) for row in inputs]
    result = subprocess.check_output([model], input='\n'.join(lines)+'\n', text=True)
    negative = subprocess.check_output([model.with_name('negative')], input='\n'.join(lines)+'\n', text=True)
    vectors = []
    for items, line in zip(inputs, result.splitlines(), strict=True):
        expected = list(map(int, line.split()))
        for caller in (0x55d46f0, 0x55d5540):
            got = simulate(image, caller, items)
            assert got['vec_and_rows'] == expected
            vectors.append(got)
    changed_rows = 0
    for items, line, run in zip(inputs, negative.splitlines(), vectors[::2], strict=True):
        actual = list(map(int, line.split()))
        expected = run['vec_and_rows'].copy()
        for i in range(len(items)-1):
            expected[3+4*i] ^= 1 << 63
            changed_rows += 1
        assert actual == expected
    assert changed_rows == 20
    print('Rust negative-zero control detected on all 20 losers. All five winners unchanged.')
    # Alter the loser's fraction bit pattern. Require a changed value, not a fault.
    bad = simulate(image, 0x55d46f0, inputs[2], patch={0x5b824a2: 1})
    assert bad['vec_and_rows'][3] == 1 and vectors[4]['vec_and_rows'][3] == 0
    # Synthetic size hints only. Stop at the error hook before dereferencing any row.
    limits = [simulate(image, 0x55d46f0, inputs[0], count=n) for n in (MAX, MAX+1)]
    assert limits == [[['alloc', MAX*40], ['error', 8, MAX*40]], [['error', 0, (MAX+1)*40]]]
    changed = simulate(image, 0x55d46f0, inputs[0], count=MAX, patch={0x5b8239d: 0x72})
    assert changed == [['error', 0, MAX*40]]
    print('Rust vs static caller + collector:', len(vectors), 'cases,', sum(len(i) for i in inputs)*2,
          'rows, 2 size edges, 2 semantic mutations detected')
    return dict(stdin=lines, stdout=result, negative=negative, runs=vectors, size_bound=MAX, limits=limits,
                fraction_mutant=bad, strict_bound_mutant=changed)
