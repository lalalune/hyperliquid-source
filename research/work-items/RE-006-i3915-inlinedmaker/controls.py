"""Counterfactual tests in the interpreter only. Never use malformed Rust values."""
from replay import Replay, Fixture, MAX, TAKER, MAKER, EXCEPTION, put, x


class Boundary(Exception):
    """Reached a selected external endpoint."""


class Stress(Replay):
    """Vary one normally constant field, or terminate a call at its ABI boundary."""

    def __init__(self, image, path, lsdas):
        super().__init__(image, path, lsdas)
        self.slots[0x141e264] = self.allocation_error
        self.slots[0x1680cab] = self.secondary
        self.returns = {}
        self.mode = None

    def setup(self, f):
        super().setup(f)
        self.returns.clear()

    def step(self, row):
        m = self.memory
        if self.mode == 'secondary' and self.unwinding and row.va in (0x44e0810, self.one, self.pair):
            # Inject a second unwind at a call with a nonzero LSDA action.
            site, saved = self.outer
            self.regs[:] = saved
            self.regs[x.RAX] = EXCEPTION + 1
            self.second = site
            return self.landing(site)
        if row.op == 'ud2' and self.mode == 'returns':
            self.rows[row.va] += 1
            raise Boundary('trap', hex(row.va))
        if self.mode == 'owned-reject' and self.unwinding and row.va == self.landing(self.outer[0]):
            # Represent an owned rejection payload. Normal step outputs use
            # only high-bit-only tags. One positive size exercises free.
            ptr = x.HEAP_BASE + 0xa000
            offset = 0xb08 if self.path == 0 else 0x628
            put(m, self.regs[x.RSP] + offset, 17, ptr, 11)
            self.owned[ptr] = (301, 17)
            self.mode = 'injected'
        if row.va == self.leg:
            addr = self.regs[x.RDI]
            self.returns[m.read(self.regs[x.RSP], 8)] = addr
            if self.mode == 'length' and self.next_leg == 0:
                base = TAKER + 0x10 if self.f.side == 0 else MAKER + 0x78
                m.write(base + 16, 8, self.length)
        if row.va in self.returns:
            addr = self.returns.pop(row.va)
            leg = self.next_leg - 1
            assert m.read(addr, 8) == 1 and m.read(addr + 0x30, 8) == 2
            if self.mode == 'nested':
                ptr = x.HEAP_BASE + 0xa000 + leg * 0x100
                count = leg + 3
                put(m, addr + 0x30, leg)
                put(m, addr + 0x58, count, ptr, count)
                self.owned[ptr] = (201 + leg, count * 32)
            elif self.mode == 'empty' and leg == 0:
                put(m, addr, 2)
        return super().step(row)

    def allocate(self, c):
        n = self.regs[x.RDI]
        if self.mode == 'length':
            raise Boundary('malloc', n)
        if self.mode == 'oom' and self.next_leg == self.fail_leg:
            self.regs[x.RAX] = 0
            return
        super().allocate(c)

    def allocation_error(self, c):
        raise Boundary('error', self.regs[x.RDI], self.regs[x.RSI])

    def secondary(self, c):
        assert self.mode == 'secondary' and self.unwinding
        assert self.landing(self.second) == self.outer[0]
        raise Boundary('panic_in_cleanup', hex(self.second), hex(self.outer[0]))

    def missing(self, c):
        if self.mode != 'returns':
            return super().missing(c)

    def invalid(self, c):
        if self.mode == 'returns':
            return
        if self.mode == 'empty':
            assert self.regs[x.RDI] == (0x642f8e8 if self.path == 0 else 0x64b65a0)
            raise Boundary('invalid')
        return super().invalid(c)

    def validate(self, c):
        super().validate(c)
        if self.mode == 'reload' and self.nsides == 2:
            self.memory.write(self.fill_ptr, 8, 2)

    def project(self, base):
        if self.mode == 'nested':
            return 'nested'
        return super().project(base)

    def boundary(self, f):
        try:
            self.trial(f)
        except Boundary as e:
            return e.args
        raise AssertionError('did not reach boundary')

    def verify(self):
        results = {}
        for side in (0, 1):
            self.mode = 'nested'
            ordinary = ['102.64', '101.32'] if side == 0 else ['101.32', '102.64']
            tail = [ordinary[0], '201.96', ordinary[1], '202.128']
            for key, args, count, prefix in (
                    ('transfer', {}, 4, 'r'),
                    ('reject', dict(margin=0), 4, 'd'),
                    ('overflow', dict(price=MAX), 4, 'd'),
                    ('unwind-validation', dict(fault='v'), 4, 'd'),
                    ('unwind-second', dict(fault='p2'), 2, 'd')):
                self.trial(Fixture(side=side, **args))
                got = [e for e in self.events if e.startswith(('d', 'r'))]
                assert got == [prefix + t for t in tail[:count]], (key, side, got)
                results[f'{side}-{key}'] = got
            self.mode = 'oom'
            for self.fail_leg in (1, 2):
                got = self.boundary(Fixture(side=side))
                assert got == ('error', 8, int(ordinary[self.fail_leg - 1].split('.')[1]))
                results[f'{side}-oom-{self.fail_leg}'] = got
            self.mode = 'length'
            for self.length in (1, (1 << 58) - 1, 1 << 58, 1 << 59, (1 << 59) + 1, MAX):
                got = self.boundary(Fixture(side=side))
                n = (self.length * 32) & MAX
                checked = self.path and self.length >= 1 << 58
                assert got == (('error', 0, n) if checked else ('malloc', n)), (self.length, got)
                results[f'{side}-length-{self.length}'] = got
            clean = Fixture(side=side, maker=-1, taker=-1)
            self.mode = 'empty'
            results[f'{side}-empty'] = self.boundary(clean)
            assert results[f'{side}-empty'] == ('invalid',)
            self.mode = 'reload'
            got = self.trial(clean).split(' ')[0]
            assert got.endswith(':-') == bool(self.path), (self.path, got)
            results[f'{side}-reload'] = got
        self.mode = 'owned-reject'
        self.trial(Fixture(fault='f0'))
        results['owned-reject'] = self.events[-1]
        assert self.events[-1] == 'd301.17'
        self.mode = 'returns'
        for key, f in [('missing', Fixture(asset=20000)), ('overflow', Fixture(price=MAX))]:
            got = self.boundary(f)
            assert got[0] == 'trap'
            results[key + '-returns'] = got
        self.mode = 'secondary'
        inject = [('house', Fixture(asset=20000))]
        if self.path:
            inject += [('pair', Fixture(fault='v')), ('first', Fixture(fault='p2'))]
        for key, f in inject:
            got = self.boundary(f)
            assert got[0] == 'panic_in_cleanup'
            results[key + '-secondary'] = got
        return results


def inverted(row):
    raw = row.bytes
    offset = int(raw[0] == 0x0f)
    assert 0x80 <= raw[1] <= 0x8f if offset else 0x70 <= raw[0] <= 0x7f
    return row.address + offset, raw[offset] ^ 1


def test_edits(img, lsdas, rows, fixtures, lines, visits):
    """Require output change or detected invalid state with one altered opcode."""
    records = []
    probe = Replay(img, 0, lsdas)
    probe.step_limit = 5000
    for row in rows:
        if not row.mnemonic.startswith('j') or row.mnemonic == 'jmp':
            continue
        addr, byte = inverted(row)
        probe.patches = {addr: byte}
        probe.cache.pop(row.address, None)
        outcome = 'unvisited' if not visits[row.address] else 'unchanged'
        i = None
        for i in visits[row.address]:
            try:
                if probe.trial(fixtures[i]) != lines[i]:
                    outcome = 'different'
                    break
            except (AssertionError, x.Halt, x.EvidenceError) as e:
                outcome = type(e).__name__
                break
        probe.cache.pop(row.address, None)
        if outcome == 'unchanged' and row.address == 0x23f6498:
            # A positive owned rejection is necessary to distinguish a
            # redundant None check from the subsequent signed cap guard.
            counterfactual = Stress(img, 0, lsdas)
            counterfactual.patches = {addr: byte}
            counterfactual.mode = 'owned-reject'
            try:
                counterfactual.trial(Fixture(fault='f0'))
            except AssertionError:
                assert counterfactual.owned == {x.HEAP_BASE + 0xa000: (301, 17)}
                outcome = 'synthetic-leak'
                i = None
        records.append([hex(row.address), row.mnemonic, hex(addr), hex(byte), i, outcome])
    return records


def field_edits(img, lsdas, rows, fixtures, lines, visits):
    """Alter a single immediate byte of a non-branch in the interpreted copy."""
    labels = {
        0x23f5494: ('market divisor shift', 11),
        0x23f557f: ('decision transfer length', 0x2a8),
        0x23f56b6: ('opposite maker side', 1),
        0x23f577a: ('taker role', 1),
        0x23f5abc: ('second constructor side', 1),
        0x23f6272: ('margin mask', 0x101),
        0x23f6291: ('accepted tail length', 0x26e),
        0x22effa8: ('priority success tag', 0x1a2),
    }
    probe = Replay(img, 0, lsdas)
    records = []
    for row in rows:
        if row.mnemonic == 'shl' and 0x22efec0 <= row.address < 0x22f0275:
            labels[row.address] = ('builder stride', 5)
        if row.address not in labels:
            continue
        label, expected = labels[row.address]
        assert row.imm_offset and row.operands[-1].imm == expected
        addr = row.address + row.imm_offset
        changed = row.bytes[row.imm_offset] ^ 1
        probe.patches = {addr: changed}
        probe.cache.pop(row.address, None)
        for i in visits[row.address]:
            try:
                if probe.trial(fixtures[i]) != lines[i]:
                    outcome = 'different'
                    break
            except (AssertionError, x.Halt, x.EvidenceError) as e:
                outcome = type(e).__name__
                break
        else:
            raise AssertionError(('missed', label))
        probe.cache.pop(row.address, None)
        records.append([hex(row.address), label, hex(addr), hex(changed), i, outcome])
    assert len(records) == 10
    return records
