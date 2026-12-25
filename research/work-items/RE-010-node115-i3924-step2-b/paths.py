"""Static #115 path comparison. The captured ELF is only read as data."""

from collections import Counter
import struct
import subprocess
import sys

sys.path.insert(0, "tools")
import x86_115 as x
from x86_115 import RAX, RDI, RSI, RDX, RCX, R8


def memcmp(m):
    a, b, n = (m.regs[r] for r in (RDI, RSI, RDX))
    assert n == 20
    left, right = [m.memory.bytes_at(addr, n) for addr in (a, b)]
    m.regs[RAX] = ((left > right)-(left < right))&x.MASK[8]


def duration(m):
    assert m.xmm[0] == x.to_bits(86400.)
    m.regs[RAX] = 86400
    m.regs[RDX] = 0
    m.keep_rdx = True


def divide(m):
    assert m.regs[RDX] == 100 and not m.regs[RCX]
    v = (m.regs[RDI]+(m.regs[RSI] << 64))//100
    m.regs[RAX] = v&x.MASK[8]
    m.regs[RDX] = v >> 64
    m.keep_rdx = True


def install(image, projection=None):
    m = x.Machine(image)
    m.real = {0x4210fa0, 0x4551fd0, 0x3ef3bd0, 0x162a9a0, 0x16290d0}
    addresses = {0x64dfb50:0x64dfb50, 0x64e0f70:0x15ed960, 0x64dfaf8:0x63efec0,
                 0x64e0f78:0x162a9a0, 0x64e0aa0:0x16290d0}
    for slot, dest in addresses.items():
        m.memory.statics[slot] = dest
    m.slots = {0x64dfb50:memcmp, 0x15ed960:duration, 0x63efec0:divide}
    if projection is not None:
        # This separate decoder uses the complete placed Rust body in place of
        # the guard. All other edges use the same static models as the target.
        body, literals = projection
        original = m.read_code

        def read_code(va, count):
            if START <= va < START + len(body):
                return body[va-START:va-START+count]
            return original(va, count)
        m.read_code = read_code
        m.memory.statics.update(literals)
    return m


def puttx(d, addr, tag, identifier, nonce, fee, tip):
    d.write(addr, 16, tag)
    d.write(addr+[112, 104, 120, 136, 120][tag], 8, nonce)
    d.write(addr+(80 if tag else 64), 16, fee)
    if tag >= 2:
        d.write(addr+96, 16, tip)
    h = addr+[232, 248, 264, 296, 280][tag]
    d.put_bytes(h, identifier.to_bytes(32, "big"))
    d.write(h+32, 4, 0)


HANDLERS = (0x2a1dd50, 0x4fb8990, 0x4fb7b60)
START = 0x4210fa0
END = 0x42114d1


def timestamp(n):
    if n == 9:
        return struct.pack('<III', 0x7fffd6de, 86399, 999999999)
    if n == 3:
        return struct.pack('<III', 0xf6402a, 60, 0)
    if n == 4 or n == 5:
        return struct.pack('<III', 0xf6401a, 59 if n == 4 else 61, 0)
    return struct.pack('<III', 0xf6401a, 60, n)


def run(m, h, inputs):
    """Start immediately after the user lookup. Stop before submit or cleanup."""
    mode, big, maximum, *numbers = inputs
    d = m.memory
    d.reset(0xa000)
    m.unsupported_flags.update(("cf", "zf", "sf", "of", "pf"))
    m.regs = [x.POISON]*16
    m.xmm = [x.POISON]*16
    sp = x.STACK_TOP-0x2000
    state = x.HEAP_BASE
    out, exchange, row, rows, items, tree = [state+i*0x1000 for i in range(3, 9)]
    pool = state+(0x25f0 if big == 1 else 0x2240)

    def addr(last):
        return bytes(19)+bytes([last])

    now = timestamp(9) if maximum else struct.pack('<III', 0xf6402a, 60, 1)
    d.put_bytes(exchange+96, now)
    d.write(row+28, 1, big)
    d.write(sp+8, 8, out)
    d.write(sp+16, 8, exchange)
    d.put_bytes(sp+32, addr(3))
    d.put_bytes(sp+0x2f0, addr(3))
    puttx(d, sp+0x1a0, *numbers[:5])
    assert (len(numbers)-5)%6 == 0
    count = (len(numbers)-5)//6
    for i in range(count):
        offset = items+i*352
        n, *args = numbers[5+6*i:11+6*i]
        d.put_bytes(offset, timestamp(n))
        puttx(d, offset+16, *args)
    descriptor = struct.pack('<3Q', 8, items, count)
    if mode <= 1:
        d.put_bytes(pool, struct.pack('<4Q', 4, rows, 3, 3))
        for i, key in enumerate([1, 3 if mode == 0 else 4, 6]):
            p = rows+((3+i)%4)*48
            d.put_bytes(p, addr(key))
            d.put_bytes(p+24, descriptor if i == 1 else struct.pack("<3Q", 0, 16, 0))
    elif mode >= 4:
        # One internal separator, two five-entry leaves. Mode 5 is a miss.
        empty = struct.pack('<3Q', 0, 16, 0)
        d.put_bytes(pool, struct.pack('<4Q', 1 << 63, tree, 1, 11))
        d.write(tree+0x1ee, 2, 1)
        d.put_bytes(tree+0x110, addr(6))
        d.put_bytes(tree+8, empty)
        left = [0, 1, 2, 3, 4] if mode == 4 else [0, 1, 2, 4, 5]
        for child, keys in enumerate([left, [7, 8, 9, 10, 11]]):
            node = tree+0x1000+child*0x300
            d.write(tree+0x1f0+child*8, 8, node)
            d.write(node+0x1ee, 2, 5)
            for i, key in enumerate(keys):
                d.put_bytes(node+0x110+i*20, addr(key))
                d.put_bytes(node+8+i*24, descriptor if key == 3 else empty)
    else:
        d.put_bytes(pool, struct.pack('<4Q', 1 << 63, tree, 0, 3))
        d.write(tree+0x1ee, 2, 3)
        for i, key in enumerate([1, 3, 6] if mode == 2 else [0, 1, 2]):
            d.put_bytes(tree+0x110+i*20, addr(key))
            d.put_bytes(tree+8+i*24, descriptor if key == 3 else struct.pack("<3Q", 0, 16, 0))
    m.regs[x.RSP] = sp
    m.regs[x.R13] = state
    m.regs[RAX] = 0 if big == 2 else row
    d.statics[0x64df508] = 0x64df508

    def copy(cpu):
        assert cpu.regs[RDX] == 368
        d.copy(cpu.regs[RDI], cpu.regs[RSI], cpu.regs[RDX])
        cpu.regs[RAX] = cpu.regs[RDI]

    m.slots[0x64df508] = copy
    snapshot = d.bytes_at(state, 0xa000)
    pc = h+0xb33
    visited = []
    selected = []
    for _ in range(10000):
        if pc == h+0xcbe or pc == h+0x5df:
            break
        if pc == START:
            selected.append(m.regs[RSI]-state)
            assert [m.regs[r] for r in (RDI, RSI, RDX, RCX, R8)] == [sp+0x570, pool, sp+0xb0, sp+0x400, sp+0x1a0]
            assert d.bytes_at(sp+0xb0, 12) == now and d.bytes_at(sp+0x400, 20) == addr(3)
        if pc == 0x3ef3bd0:
            visited.append(m.regs[RDI])
        if pc not in m.cache:
            m.cache[pc] = x.decode(m.read_code, pc)
        m.seen.add(pc)
        pc = m.step(m.cache[pc])
    else:
        raise AssertionError("path limit")
    assert m.regs[x.RSP] == sp
    assert snapshot[:0x3000] == d.bytes_at(state, 0x3000)
    assert snapshot[0x4000:] == d.bytes_at(exchange, 0x6000)
    assert len(visited)%2 == 0 and all(p == sp+0x1a0 for p in visited[1::2])
    active = [(p-items-16)//352 for p in visited[::2]]
    assert all(0 <= i < count and p == items+16+i*352 for i, p in zip(active, visited[::2]))
    assert len(selected) == 1
    if pc == h+0xcbe:
        assert d.read(sp+0x570, 1) == 37 and m.regs[RSI] == state and m.regs[RDX] == int(big == 1)
        assert d.bytes_at(m.regs[RCX], 336) == d.bytes_at(sp+0x1a0, 336)
        assert d.bytes_at(m.regs[RCX]+336, 20) == addr(3)
        return (selected[0], 0, 0), active
    assert d.read(out+16, 2) == 0x160 and d.read(out+32, 1) == 3
    assert d.read(out+48, 8) == d.read(sp+0x580, 8)
    return (selected[0], d.read(out+16, 2), d.read(out+48, 8)), active


def fixtures():
    limit = (1 << 128)-1
    # In each pair the old and new nonce are equal. The cache identifiers
    # differ only in byte 31. Values are synthetic, including mixed tags.
    for old in range(5):
        for new in range(5):
            for i, (fee, candidate, tip, offer) in enumerate([
                (101, 110, 0, 0), (101, 111, 0, 0), (101, 112, 0, 0),
                (100, 110, 100, 109), (100, 110, 100, 110),
                (100, 110, 100, 0), (100, 110, 0, 1), (0, 0, 1, 1),
                (limit//110, limit//110*110//100, 1, 1),
                (limit//110+1, limit, 0, 0), (limit, limit, 1, 1),
                (0, 0, limit//110+1, limit), (0, 0, limit, 0),
                (1 << 80, (110 << 80)//100-1, 1, 1),
                (1 << 80, (110 << 80)//100, 1, 1),
            ]):
                yield f'fee-{old}-{new}-{i}', [(i%2)*2, i%3, 0, new, 1, 8, candidate, offer, 2, old, 2, 8, fee, tip]
    duplicate = [2, 2, 1, 8, 101, 100]
    expired = [1, *duplicate[1:]]
    low = [2, 2, 2, 8, 101, 100]
    miss = [2, 2, 2, (1 << 63)+8, 101, 100]
    for mode in range(6):
        for flag in range(3):
            for label, rows in [
                ('empty', []), ('duplicate', duplicate), ('exact-day', expired),
                ('older', [0, *expired[1:]]), ('next-date', [3, *duplicate[1:]]),
                ('earlier-second', [4, *duplicate[1:]]), ('later-second', [5, *duplicate[1:]]), ('high-nonce', miss),
                ('first-fee', low+duplicate), ('first-id', duplicate+low),
                ('late-hit', expired+miss+duplicate),
                ('saturated', [9, *duplicate[1:]]),
                ('id-first', [2, 4, 1, 99, 101, 10])]:
                yield f'{label}-{mode}-{flag}', [mode, flag, int(label == 'saturated'), 2, 1, 8, 110, 100, *rows]
    for i in range(5):
        yield f'cache-{i}', [0, 0, 0, i, 1, 1, 1, 0, 2, i, 1, 1, 1, 0]


def differential(image, driver, projection):
    rows = list(fixtures())
    data = ''.join(' '.join(map(str, args))+'\n' for _, args in rows)
    out = subprocess.check_output([driver], input=data, text=True)
    assert len(out.splitlines()) == len(rows)
    target = install(image)
    compiler = install(image, projection)
    lines = ['case\tinputs\tpool\touter\trust\tcentral\ttimed\trecording\tplaced_central\tcompared_rows']
    totals = Counter()
    original = {}
    for (label, args), answer in zip(rows, out.splitlines(), strict=True):
        expected = tuple(map(int, answer.split()))
        results = [run(target, h, args) for h in HANDLERS]
        results.append(run(compiler, HANDLERS[0], args))
        assert results.count(results[0]) == 4 and results[0][0] == expected, (label, args, expected, results)
        original[label] = expected
        pool, outer, code = expected
        totals[code] += 1
        lines.append('\t'.join([label, ' '.join(map(str, args)), hex(pool), hex(outer), str(code),
                              *[str(r[0][2]) for r in results], ','.join(map(str, results[0][1])) or '-']))
    print('Rust vs static paths', len(rows), 'x 3, per-copy results', dict(sorted(totals.items())))
    print('Placed Rust guard in central path', len(rows), 'matches')
    observed = sorted(pc for pc in target.seen if START <= pc < END)
    print('Distinct target guard instruction starts traversed', len(observed))

    # Perturb one decoded field at a time. Each case must actually change
    # the status, rather than faulting or disappearing from the case set.
    controls = []
    for va, before, after, label in [
            (0x42112aa, 0x86, 0x82, 'exact-day-0-0'),
            (0x421130c, 0x84, 0x85, 'duplicate-2-1'),
            (0x4211362, 0x85, 0x84, 'high-nonce-0-2'),
            (0x4211391, 110, 109, 'fee-0-1-0'),
            (0x4211457, 110, 109, 'fee-2-3-3'),
            (0x42114a1, 42, 43, 'first-fee-2-2')]:
        assert image.blob[image.offset(va)] == before
        mutant = install(image)
        mutant.patches[va] = after
        result, _ = run(mutant, HANDLERS[0], dict(rows)[label])
        assert result[2] != original[label][2]
        controls.append([hex(va), before, after, label, original[label][2], result[2]])
    print('Status-changing decoder mutations', len(controls))
    return '\n'.join(lines)+'\n', controls, observed
