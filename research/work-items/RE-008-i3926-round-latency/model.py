# SPDX-License-Identifier: MIT
"""Offline synthetic round-retention inputs for the #115 instruction model."""
from fractions import Fraction
from itertools import product
import math
import struct
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import x86_115 as x

RING, TREE, OBS = 0x57D4AF0, 0x514EF40, 0x5A72580
BASE = x.HEAP_BASE
OWNER = BASE
ROUNDS, MAP, LOGS, START = [OWNER + n for n in (264, 328, 360, 392)]
MEMBERS, PAIR = BASE + 512, BASE + 768
LOGROWS = BASE + 0xC000
STATS, ROOT, SET, COPY = [BASE + 0x1000 * j for j in range(2, 6)]
VOTES = BASE + 0x20000
LEAVES = [BASE + 0x10000 + 1024 * j for j in range(3)]
DATE = (2024 << 13) | (1 << 4) | 6
BN = 1_000_000_000
AT = 100 * BN
SENTINEL = 1 << 63


def need(test, reason):
    if not test:
        raise ValueError(reason)


def key(who):
    return who.to_bytes(20, 'big')


def stamp(delta):
    return struct.pack('<III', DATE, *divmod(AT + delta, BN))


class Retain(x.Machine):
    def __init__(self, image, patches):
        super().__init__(image, patches)
        self.samples = []

    def step(self, row):
        if row.va == OBS:
            self.samples.append((self.regs[x.RDI], self.memory.bytes_at(self.regs[x.RSI], 12),
                                 x.to_float(self.xmm[0])))
        return super().step(row)

    def step_vector(self, row, op):
        # The common model stops at the signed 32-bit form. Keep this
        # extension local to the three subsecond conversions under test.
        if op == 'cvtsi2sd' and not self.encoding_rex(row) & 8:
            need(row.va in (0x57D4EBF, 0x514F74B, 0x5A72747), 'unexpected conversion')
            n = self.get(row.b, 4)
            self.set_low(row.a[1], x.to_bits(float(n if n < 2**31 else n - 2**32)))
            return
        super().step_vector(row, op)


def run(image, outer, ballots, storage, now, start, previous, votes, members, count, patches=None):
    need(outer in ('ring', 'tree') and ballots in ('ring', 'tree')
         and storage in ('ring', 'tree'), 'layout')
    need(len(set(members)) == len(members), 'duplicate member')
    need(len({who for who, _ in votes}) == len(votes), 'duplicate vote')
    need(count >= 0, 'round count')
    m = Retain(image, patches)
    mem = m.memory

    def word(p, v):
        mem.write(p, 8, v)

    def get(p):
        return mem.read(p, 8)

    mem.put_bytes(START, stamp(start))
    addresses = [1, 2, 3, 4]
    # Stats are 104-byte values, after a 24-byte key lane in the ring.
    # Leaf values start at +8 and leaf keys at +0x480.
    stats = {}
    if storage == "tree":
        word(MAP, SENTINEL)
        word(MAP + 8, STATS)
        word(MAP + 24, len(addresses))
        mem.write(STATS + 0x55E, 2, len(addresses))
    else:
        for j, v in enumerate((8, STATS, 6, len(addresses))):
            word(MAP + j * 8, v)
    for j, who in enumerate(addresses):
        if storage == "tree":
            mem.put_bytes(STATS + 0x480 + 20 * j, key(who))
            p = STATS + 8 + 104 * j
        else:
            row = STATS + ((j + 6) % 8) * 128
            mem.put_bytes(row, key(who))
            p = row + 24
        stats[who] = p
        word(p + 32, x.to_bits(1.))
        if previous:
            word(p, 1)
            word(p + 8, x.to_bits(0.75))
        mem.put_bytes(p + 68, stamp(-60 * BN))
        word(p + 80, previous)
        mem.put_bytes(p + 88, stamp(-2 * BN))

    # A round owns a distinct vote map. Wrap the ring at the first vote.
    rounds = {}
    for index in range(count):
        number = 7 + index
        offset = index * BN
        pair = PAIR + 56 * index
        items = VOTES + 512 * index
        word(pair, number)
        mem.put_bytes(pair + 40, stamp(offset))
        if ballots == 'tree':
            word(pair + 8, SENTINEL)
            word(pair + 16, items if votes else 0)
            word(pair + 32, len(votes))
            mem.write(items + 0x16a, 2, len(votes))
            for j, (who, delta) in enumerate(votes):
                mem.put_bytes(items + 8 + j * 20, key(who))
                mem.put_bytes(items + 0xe4 + j * 12, stamp(offset + delta))
        else:
            for j, v in enumerate((8, items, 7, len(votes))):
                word(pair + 8 + 8 * j, v)
            for j, (who, delta) in enumerate(votes):
                r = items + ((j + 7) % 8) * 32
                mem.put_bytes(r, key(who) + stamp(offset + delta))
        rounds[number] = mem.bytes_at(pair, 56)
    # The member set itself stays intact. Each expired round clones it.
    if members:
        word(MEMBERS, SET)
        word(MEMBERS + 16, len(members))
        mem.write(SET + 0xe6, 2, len(members))
        for j, who in enumerate(members):
            mem.put_bytes(SET + 8 + 20 * j, key(who))
    original_set = mem.bytes_at(SET, 232)
    written, allocated, freed = [], [], []
    # Pre-existing log entries exercise the normal occupied-entry lookup.
    logs = {}
    for j, v in enumerate((8, LOGROWS, 6, len(addresses))):
        word(LOGS + 8 * j, v)
    for j, who in enumerate(addresses):
        row = LOGROWS + 200 * ((j + 6) % 8)
        mem.put_bytes(row, key(who))
        logs[row + 24] = who

    def compare(cpu):
        n = cpu.regs[x.RDX]
        need(n == 20, 'memcmp length')
        a, b = (mem.bytes_at(cpu.regs[r], n) for r in (x.RDI, x.RSI))
        cpu.regs[x.RAX] = ((a > b) - (a < b)) & 0xffffffff

    def copy(cpu):
        dst, src, n = (cpu.regs[r] for r in (x.RDI, x.RSI, x.RDX))
        mem.put_bytes(dst, mem.bytes_at(src, n))
        cpu.regs[x.RAX] = dst

    def malloc(cpu):
        size = cpu.regs[x.RDI]
        p = COPY + len(allocated) * 2048
        need(0 < size <= 2048 and p + size <= LOGROWS, "unexpected allocation")
        allocated.append((p, size))
        cpu.regs[x.RAX] = p

    def free(cpu):
        freed.append((cpu.regs[x.RDI], cpu.regs[x.RSI]))

    def exponent(cpu):
        cpu.xmm_result = x.to_bits(math.exp(x.to_float(cpu.xmm[0])))

    def fma(cpu):
        a, b, c = (Fraction(x.to_float(v)) for v in cpu.xmm[:3])
        cpu.xmm_result = x.to_bits(float(a * b + c))

    clocks = []

    def clock(cpu):
        clocks.append(now)
        mem.put_bytes(cpu.regs[x.RDI], stamp(now))

    def write(cpu):
        dest, clock, r = (cpu.regs[k] for k in (x.RDI, x.RSI, x.RDX))
        need(mem.bytes_at(clock, 12) == stamp(now), 'log sampling time')
        need(mem.bytes_at(r + 16, 12) == stamp((get(r) - 7) * BN), 'log round time')
        written.append((logs[dest], get(r), x.to_float(get(r + 8))))

    m.calls = {0x4E3B880: write}
    m.real = {
        # Dispatch, both round predicates and the EMA.
        0x4DE2150, 0x57F1D60, RING, TREE, OBS,
        # Vote traversal, statistics lookup and the two log-entry helpers.
        0x5137C50, 0x57F8090, 0x4DCB0D0, 0x4DA6AB0, 0x57F6730,
        # Copy, removal, drop and collection paths for the trees and rings.
        0x521B4D0, 0x51D84E0, 0x51DC470, 0x4D317E0, 0x4D30990, 0x4D2EC40,
        0x4D17720, 0x57D7420, 0x51DF460, 0x5B8B000, 0x524F190, 0x51DAB00, 0x52522C0,
    }
    for slot, hook in [
        (0x64E0990, clock), (0x64DF498, lambda _: None), (0x64DFB50, compare),
        (0x64DF508, copy), (0x64DF568, copy), (0x64DF480, malloc),
        (0x64DF4A0, free), (0x64E0FC8, exponent), (0x64E0FD0, fma),
    ]:
        mem.statics[slot] = slot
        m.slots[slot] = hook
    for slot in [0x64E0F70, 0x64E0F78, 0x64E0AA0, 0x64E0FC0]:
        mem.statics[slot] = image.relative()[slot]
        m.real.add(image.relative()[slot])
    # The 33-key tree has three leaves and two internal separators.
    if outer == 'ring':
        for j, v in enumerate((64, PAIR, 0, count)):
            word(ROUNDS + j * 8, v)
    elif count == 33:
        for j, v in enumerate((SENTINEL, ROOT, 1, count)):
            word(ROUNDS + j * 8, v)
        mem.write(ROOT + 0x272, 2, 2)
        for j, leaf in enumerate(LEAVES):
            word(ROOT + 0x278 + 8 * j, leaf)
            word(leaf + 0x210, ROOT)
            mem.write(leaf + 0x270, 2, j)
            mem.write(leaf + 0x272, 2, (10, 10, 11)[j])
        for j in range(count):
            page, slot = (ROOT, j // 11) if j in (10, 21) else (LEAVES[j // 11], j % 11)
            word(page + 0x218 + 8 * slot, 7 + j)
            mem.copy(page + 48 * slot, PAIR + 56 * j + 8, 48)
    else:
        for j, v in enumerate((SENTINEL, ROOT, 0, count)):
            word(ROUNDS + j * 8, v)
        mem.write(ROOT + 0x272, 2, count)
        for j in range(count):
            word(ROOT + 0x218 + 8 * j, 7 + j)
            mem.copy(ROOT + 48 * j, PAIR + 56 * j + 8, 48)
    m.run(0x5A722F0, {x.RDI: OWNER, x.RSI: MEMBERS})
    kept = get(ROUNDS + 24)
    need(clocks == [now], 'clock count')
    need(mem.bytes_at(SET, 232) == original_set, 'member set mutated')
    large = get(ROUNDS) == SENTINEL
    need(large == (outer == 'tree' and kept >= 32), 'demotion')
    need((RING in m.seen) == (outer == 'ring') and (TREE in m.seen) == (outer == 'tree'), 'outer path')
    need(0 <= kept <= count, 'retained count')
    remaining = []
    if large:
        need(get(ROUNDS + 8) == ROOT and get(ROUNDS + 16) == 1, 'two-level tree')
        for j, leaf in enumerate(LEAVES):
            need(get(ROOT + 0x278 + 8 * j) == leaf, 'leaf order')
            for n in range(mem.read(leaf + 0x272, 2)):
                number = get(leaf + 0x218 + 8 * n)
                need(mem.bytes_at(leaf + 48 * n, 48) == rounds[number][8:], 'retained leaf')
                remaining.append(number)
            if j < 2:
                number = get(ROOT + 0x218 + 8 * j)
                need(mem.bytes_at(ROOT + 48 * j, 48) == rounds[number][8:], 'retained root')
                remaining.append(number)
    else:
        for j in range(kept):
            pos = get(ROUNDS + 8) + 56 * ((get(ROUNDS + 16)+j)%get(ROUNDS))
            number = get(pos)
            need(mem.bytes_at(pos, 56) == rounds[number], 'retained pair')
            remaining.append(number)
    need(len(remaining) == kept, 'retained keys')
    need(len(set(remaining)) == len(remaining), 'duplicate retained round')
    # Every removed round owns an independent vote map.
    retired = [(VOTES + j * 512, 368 if ballots == 'tree' else 256) for j in range(count)
               if 7 + j not in remaining and (votes or ballots == 'ring')]
    if outer == 'tree' and not large:
        if count == 33:
            retired.extend((leaf, 632) for leaf in LEAVES)
            retired.append((ROOT, 728))
        else:
            retired.append((ROOT, 632))
    retired.extend((ptr, n) for ptr, n in allocated if ptr != get(ROUNDS + 8))
    need(sorted(retired) == sorted(freed), f'allocations {retired} vs {freed}')
    owners = {p + 16: who for who, p in stats.items()}
    samples = [(owners[dest], unpack(when), x.to_bits(sample)) for dest, when, sample in m.samples]
    # Project the just-updated records and a missing key with the existing reader.
    result = []
    env, query, out = BASE + 0xD000, BASE + 0xD100, BASE + 0xD200
    word(env, env + 8)
    word(env + 8, MAP)
    for who in addresses + [5]:
        mem.put_bytes(query, key(who))
        m.run(0x5A327A0, {x.RDI: out, x.RSI: env, x.RDX: query})
        need(get(out) == int(who in stats), 'query presence')
        if who in stats:
            p = stats[who]
            need(mem.bytes_at(out + 8, 20) == key(who), 'projection key')
            need(get(p) in (0, 1), 'latest tag')
            latest = bits(get(p + 8)) if get(p) else '-'
            result.append(':'.join((str(who), str(get(p + 80)), latest,
                                    str(unpack(mem.bytes_at(p + 88, 12))),
                                    bits(get(p + 16)), bits(get(p + 24)), bits(get(out + 32)))))
    lines = [f'{who}:{n}:{bits(x.to_bits(value))}' for who, n, value in written]
    return (','.join(map(str, remaining)) or '-', ','.join(lines) or '-', ','.join(result)), samples


def bits(word):
    return f'{word:016x}'


def unpack(b):
    day, seconds, nanos = struct.unpack('<III', b)
    need(day == DATE and nanos < BN, 'timestamp')
    return seconds * BN + nanos - AT


LIMIT = 200_000_000
ALL = [1, 2, 3, 4]
MIXED = [(1, -1), (2, LIMIT - 1), (3, LIMIT), (5, 50)]
# Clock and start in nanoseconds relative to the first round, previous
# latest round, (key, vote delay) pairs, members and number of rounds.
CASES = {
    'before': (LIMIT - 1, -BN, 0, MIXED, ALL, 1),
    'exact': (LIMIT, -BN, 0, MIXED, ALL, 1),
    'after': (LIMIT + 1, -BN, 0, [(1, LIMIT + 1), (2, 0), (4, 10)], ALL, 1),
    'start-equal': (LIMIT, LIMIT, 0, MIXED, ALL, 1),
    'cutoff': (LIMIT, 0, 0, MIXED, ALL, 1),
    'older-vote': (LIMIT, -BN, 0, [(1, -3 * BN), (2, -BN)], ALL, 1),
    'same-number': (LIMIT, -BN, 7, MIXED, ALL, 1),
    'older-number': (LIMIT, -BN, 1 << 63, MIXED, ALL, 1),
    'nonmember': (LIMIT, -BN, 0, [(1, 70), (2, LIMIT), (5, 15)], [3, 5], 1),
    'empty-votes': (LIMIT, -BN, 0, [], ALL, 1),
    'no-members': (LIMIT, -BN, 0, MIXED, [], 1),
    'keep-tree': (LIMIT, -BN, 0, [], [], 33),
    'demote-tree': (BN + LIMIT, -BN, 0, [], [], 33),
    'three-rounds': (BN + LIMIT, -BN, 7, MIXED, ALL, 3),
}


def controls(image):
    # Earlier / later equality at the deadline, the individual vote
    # threshold and the maximum-round update, independently in both arms.
    for outer, name, site, old, new in (
        ('ring', 'exact', 0x57D4C67, 0x76, 0x72),
        ('tree', 'exact', 0x514F194, 0x77, 0x73),
        ('ring', 'exact', 0x57D50F3, 0x86, 0x82),
        ('tree', 'exact', 0x514F994, 0x86, 0x82),
        ('ring', 'same-number', 0x57D51CF, 0x86, 0x82),
        ('tree', 'same-number', 0x514FBF2, 0x86, 0x82),
    ):
        need(image.blob[image.offset(site)] == old, 'branch byte')
        for arm in ('ring', 'tree'):
            args = (image, arm, 'ring', 'tree', *CASES[name])
            original = run(*args)[0]
            changed = run(*args, patches={site: new})[0]
            need((original != changed) == (arm == outer), f'wrong arm at {site:#x}')
        print(f'{site:#x} {outer} only')

    # SETB to SETBE forces a premature demotion with exactly 32 rows left.
    site = 0x4DE2396
    need(image.blob[image.offset(site)] == 0x92, 'size condition')
    try:
        run(image, 'tree', 'ring', 'ring', *CASES['keep-tree'], patches={site: 0x96})
    except ValueError as exc:
        need(str(exc) == 'demotion', str(exc))
    else:
        raise ValueError('missed early demotion')
    print('0x4de2396 premature demotion detected')


def conversions(image):
    m = Retain(image, None)
    for pc in (0x57D4EBF, 0x514F74B, 0x5A72747):
        row = x.decode(m.read_code, pc)
        need(row.op == 'cvtsi2sd' and row.b == ('r', x.RSI), 'conversion operand')
        for n in (-(1 << 31), -999_999_999, -1, 0, 1, 999_999_999, (1 << 31) - 1):
            m.regs[x.RSI] = (0xCAFEBABE << 32) | (n & 0xffffffff)
            m.xmm[0] = 7 << 64
            m.step(row)
            need(m.xmm[0] == ((7 << 64) | x.to_bits(float(n))), 'signed nanos')
    print('21 signed nanosecond checks')


def replay(image):
    # Bind the observed clock wrapper, dispatcher, predicates, EMA and reader.
    for address, length in [(0x5A722F0, 102), (0x4DE2150, 1030), (RING, 2700),
                            (TREE, 6032), (OBS, 846), (0x5A327A0, 568)]:
        need(image.exact_fde(address) == (address, address + length), 'FDE extent')
    conversions(image)
    rows = []
    for name, args in CASES.items():
        now, start, previous, votes, members, count = args
        observed = [run(image, *layouts, *args) for layouts in product(('ring', 'tree'), repeat=3)]
        need(all(pair == observed[0] for pair in observed), name)
        (kept, lines, stats), samples = observed[0]
        print(f'{name} x8 retained={kept} samples={len(samples)}')
        inputs = [name, now, start, previous, count, ','.join(f'{k}:{t}' for k, t in votes) or '-',
                  ','.join(map(str, members)) or '-']
        rows.append('\t'.join(map(str, [*inputs, kept, lines, stats])) + '\n')
    controls(image)
    return ''.join(rows)


if __name__ == '__main__':
    need(replay(x.load_image()) == (HERE / 'cases.tsv').read_text(), 'recorded state')
