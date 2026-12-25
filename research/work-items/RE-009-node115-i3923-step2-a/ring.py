# SPDX-License-Identifier: MIT
"""Offline interpretation from the two watermark checks through the split return."""
import hashlib
import struct
import subprocess

import x86_115 as x

START = 0x4DE4A60
MAX = 2**64 - 1
SITES = [(0x5A04E40, 0x5A0580D, 0x5A0584E, x.R12, 0x98, 0xD8, 0x5A05EA1),
         (0x5A06600, 0x5A07039, 0x5A0707C, x.R15, 0xA8, 0xF0, 0x5A076B9)]
ENGINE, BUFFER, RESULT = x.HEAP_BASE, x.HEAP_BASE + 0x1000, x.HEAP_BASE + 0x2000
MAP, SP = ENGINE + 0x3e0, x.STACK_TOP - 0x1000
HEADER = struct.Struct('<4Q')


def fixtures():
    # Nonempty, spare-capacity ring with all keys below MAX.
    for wm in (0, 4, 5, 6, 9, 10, 11, 14, 15, MAX):
        yield 5, 3, wm, [5, 10, 15]
    for cap, n in [(0, 0), (7, 0), (1, 1), (5, 3), (7, 7), (12, 9), (31, 31), (36, 32)]:
        keys = [MAX * i // (n - 1) for i in range(n)] if n > 1 else [MAX] * n
        for head in sorted({0, max(0, cap - 1), cap // 2, max(0, cap - n + 1) % (cap or 1)}):
            for wm in sorted({0, 2**63 - 1, 2**63, MAX - 1, MAX, *keys, *(k-1 for k in keys if k)}):
                yield cap, head, wm, keys


class Text:
    def __init__(self, target):
        self.blob = target.data
        self.text = target.section(START)

    def offset(self, va):
        assert 0 <= va - self.text['address'] < self.text['size']
        return va - self.text['address'] + self.text['offset']


def fixture(machine, spec, case, present=True):
    _, entry, call, context, out, key, skip = spec
    cap, head, wm, keys = case
    mem = machine.memory
    mem.reset(0x3000)
    machine.regs[:] = [x.POISON] * 16
    machine.regs[x.RSP] = SP
    machine.regs[context] = ENGINE
    mem.write(ENGINE, 1, int(present))
    mem.write(ENGINE+8, 8, wm)
    ptr = BUFFER if cap else 8
    mem.put_bytes(MAP, HEADER.pack(cap, ptr, head, len(keys)))
    for i, k in enumerate(keys):
        data = bytes((37*i + 3*j) & 255 for j in range(32))
        mem.put_bytes(ptr + 40*((head+i) % cap), struct.pack('<Q', k) + data)
    original = mem.bytes_at(BUFFER, cap*40)
    trace = []

    def alloc(m):
        size = m.regs[x.RDI]
        assert 0 < size <= 40*cap and not trace
        trace.append(('malloc', size))
        m.regs[x.RAX] = RESULT

    def copy(m):
        dst, src, size = (m.regs[r] for r in (x.RDI, x.RSI, x.RDX))
        assert size % 40 == 0
        if size:
            assert BUFFER <= src and src+size <= BUFFER+cap*40
            assert RESULT <= dst and dst+size <= RESULT+trace[0][1]
            mem.copy(dst, src, size)
        trace.append(('copy', dst-RESULT if dst != 8 else None,
                      src-BUFFER if src != 8 else None, size))
        m.regs[x.RAX] = dst

    machine.slots = {0x6355830: alloc, 0x64df508: copy}
    mem.statics = {0x64df480: 0x6355830, 0x64df508: 0x64df508}
    pc = entry
    for _ in range(700):
        if pc in (call+5, skip):
            break
        assert entry <= pc <= call or START <= pc < START + 1594
        if pc == call:
            assert machine.regs[x.RDI] == SP + out and machine.regs[x.RSI] == MAP
            assert machine.regs[x.RDX] == SP + key
            assert mem.read(SP + key, 8) == min(wm+1, MAX)
        if pc not in machine.cache:
            machine.cache[pc] = x.decode(machine.read_code, pc)
        machine.seen.add(pc)
        pc = machine.step(machine.cache[pc])
    assert pc == (call+5 if present else skip) and machine.regs[x.RSP] == SP
    assert mem.bytes_at(BUFFER, cap*40) == original
    if not present:
        assert not trace and mem.bytes_at(MAP, 32) == HEADER.pack(cap, ptr, head, len(keys))
        return
    assert machine.regs[x.RAX] == SP + out
    c, old, h, low = HEADER.unpack(mem.bytes_at(MAP, 32))
    high, new, off, used = HEADER.unpack(mem.bytes_at(SP + out, 32))
    assert (c, old, h) == (cap, ptr, head)
    assert (high, new, off, used) == (len(keys)-low, RESULT if high else 8, 0, high)
    if high:
        assert trace[0] == ('malloc', 40*high)
    else:
        assert all(op[0] == 'copy' and op[-1] == 0 for op in trace)
    assert mem.bytes_at(RESULT+40*high, 16) == bytes([x.STACK_MARK])*16

    def ring(n):
        first = min(n, cap-head)
        return (struct.pack('<3Q', cap, first, n-first) +
                original[head*40:(head+first)*40] + original[:40*(n-first)])

    data = ring(len(keys)) + ring(low) + struct.pack('<3Q', high, high, 0)
    return data + mem.bytes_at(RESULT, 40*high), low, trace


def compare(target, executable, inclusive):
    cases = list(fixtures())
    inputs = ''.join(' '.join(map(str, (c, h, w, *rows)))+'\n' for c,h,w,rows in cases)
    rust = subprocess.check_output([executable], input=inputs.encode())
    wrong = subprocess.check_output([inclusive], input=inputs.encode())
    assert len(wrong) == len(rust) and wrong != rust
    machine = x.Machine(Text(target))
    machine.real = {START}
    # Reverse the unsigned slice choice in an isolated decoder overlay.
    branch = 0x4de4b4b
    assert target.read(branch, 2) == bytes.fromhex('0f83')
    mutant = x.Machine(Text(target), {branch+1: 0x82})
    mutant.real = {START}
    examples, totals = [], []
    for spec in SITES:
        fixture(machine, spec, cases[-1], False)
        offset = wrapped = two = killed = 0
        for case in cases:
            cap, head, wm, keys = case
            result, low, trace = fixture(machine, spec, case)
            assert rust[offset:offset+len(result)] == result, (spec, case, low, trace)
            killed += wrong[offset:offset+len(result)] != result
            offset += len(result)
            wrapped += head + len(keys) > cap
            two += sum(op[0] == 'copy' and op[-1] > 0 for op in trace) == 2
            if cap == 5 and head == 3 and wm in (0, 9, 10, MAX) or cap == 7 and head == 6 and wm == MAX:
                examples.append(dict(site=hex(spec[2]), case=case, lower_count=low, calls=trace,
                                     snapshot_sha256=hashlib.sha256(result).hexdigest()))
        assert offset == len(rust) and two > 0 and killed > 0
        probe = (5, 3, 15, [5, 10, 15])
        normal = fixture(machine, spec, probe)
        inverted = fixture(mutant, spec, probe)
        assert normal[1] == 3 and inverted[1] == 2 and normal[0] != inverted[0]
        totals.append(dict(site=hex(spec[2]), present=len(cases), absent=1, wrapped=wrapped,
                           two_nonempty_copies=two, bytes=offset, inclusive_mutant_differences=killed,
                           branch_mutant_lower_counts=[normal[1], inverted[1]]))
    return dict(totals=totals, examples=examples, rust_output_sha256=hashlib.sha256(rust).hexdigest(),
                inputs_sha256=hashlib.sha256(inputs.encode()).hexdigest(),
                split_instructions_seen=len([a for a in machine.seen if START <= a < START+1594]))
