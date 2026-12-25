# SPDX-License-Identifier: MIT
"""Compare the new Rust object's call boundaries with #115, including zero transfers."""
import hashlib
import importlib.util
import json
from collections import Counter
import subprocess
from types import FunctionType

import fees_credit_distribution_115 as ref

U = ref.U64
BASE = ref.F_DIST


class Probe(ref.Machine):
    """Observe the existing interpreter without changing its opcode or stub semantics."""
    def run(self, entry, limit=5000):
        if entry == BASE:
            self.events, self.reads = [], []
            self.ledger, self.key, self.record = (self.regs[ref.R[r]] for r in ('rdi', 'rdx', 'rcx'))
            self.rows = self.arenas[-1]
            self.outer_rsp = self.regs[ref.R['rsp']] - (6 * 8 + 0xa8)
        return super().run(entry, limit)

    def load(self, addr, size):
        if hasattr(self, 'rows') and self.rows.base <= addr < self.rows.base + self.rows.size:
            self.reads.append((addr - self.rows.base, size))
        return super().load(addr, size)

    def call(self, ins):
        operand, = ins.ops
        dst = operand[1] if operand[0] == 't' else self.ea(operand)
        if ins.va >= BASE:
            di, si, dx, cx = (self.regs[ref.R[r]] for r in ('rdi', 'rsi', 'rdx', 'rcx'))
            if dst == ref.F_CREDIT:
                assert (di, dx) == (self.ledger, self.key)
                assert self.regs[4] == self.outer_rsp
                source = {self.record+0x48: 'fallback', self.outer_rsp+0x90: 'row'}[si]
                self.events.append((source, ref.uid_at(self, si), dx, cx))
            elif dst == ref.S_ENTRY_KEYED:
                assert si == self.record + 0x10
                self.events.append(('recipient', ref.uid_at(self, si)))
            elif dst == ref.HOOK_SLOT:
                self.events.append(('diagnostic', di, si))
        return super().call(ins)


def interpret(img, code, case):
    instances = []
    def machine(*args):
        instances.append(Probe(*args))
        return instances[0]
    # Scope the observer to this one invocation of evaluate.
    fn = FunctionType(ref.evaluate.__code__, dict(vars(ref), Machine=machine))
    result = fn(img, code, case)
    assert result['status'] == 'ok' and not result['bad']
    m, = instances
    result.update(events=m.events, reads=m.reads)
    return result


def scenarios():
    patterns = [(), ((0, 3),), ((1, 4),), ((99999, 1), (1, 0)), ((100000, 1),),
                ((100999, 1),), ((101000, 1),), ((101001, 1),), ((U, 2),),
                ((100000, 2), (0, 0), (100000, 3)),
                ((70000, 4), (40000, 5), (30000, 4)),
                ((29000, 1), (10000, 2), (61000, 0)),
                ((101001, 3), (101000, 4), (50000, 5), (50000, 5), (0, 1))]
    totals = (0, 1, 7, 99, 100, 101, 99999, 100000, 2**53-1, 2**53, 2**53+1,
              2**63-1, 2**63, 2**63+1, U-2048, U-2047, U-1024, U-1023, U-15, U)
    for index, total in enumerate(totals):
        for rows in patterns:
            for mode in range(4):
                key = (0, 9, 1 << 63, U)[mode]
                start = (0, 17, U, U-1)[mode]
                init = tuple(((k, uid, key, off), start) for uid in range(10)
                             for k, size in [('L', 48), ('S', 8)] for off in range(0, size, 8))
                yield ref.scenario(key=key, sec=total, cap_none=False, elems=rows, init=init,
                    flag=int(mode != 0), amt=(0, 7, 1, 2)[mode], addr1=0 if mode == 3 else 1,
                    addr2=index % 5, gross=(0, 19, 0, U)[mode], rebate=(0, 3, 1, 0)[mode],
                    prot=(0, 5, 1, 0)[mode], known=frozenset(range(10)) if mode else frozenset()), bool(mode)
    # Vacant recipient, distinct from the payer. The earlier matrix
    # preloads every primary recipient to stress saturated additions.
    for amount in (0, 1, U):
        key = 5
        init = tuple(((k, uid, key, off), 0) for uid in range(10)
                     for k, size in [('L', 48), ('S', 8)] for off in range(0, size, 8))
        yield ref.scenario(key=key, flag=1, amt=amount, gross=9, rebate=2, prot=1, init=init), False
    for flag in (0, 1):
        for prot in (0, 1):
            yield ref.scenario(flag=flag, gross=1, rebate=2, prot=prot, sec=U, cap_none=True,
                               known=frozenset(range(10))), True


def effect(got):
    return [got[k] for k in ('events', 'hooks', 'touch', 'cells')]


def check(img, fdes, body, fixture, previous, sites):
    spec = importlib.util.spec_from_file_location('indexed_vectors', previous/'replay.py')
    prior = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(prior)
    def instructions(raw):
        # Decode exactly this body and follow only the shared secondary-credit FDE.
        code = []
        pos = 0
        while pos < len(raw):
            code.append(ref.decode_one(raw, pos, BASE+pos))
            pos += code[-1].size
        assert b''.join(i.raw for i in code) == raw
        return code + ref.decode_range(img, ref.F_CREDIT, fdes.range_of(ref.F_CREDIT)['end'])
    original = img.read(BASE, fdes.range_of(BASE)['end'] - BASE)
    a, b = instructions(original), instructions(body)
    lines, expected, hooks, samples = [], [], [], []
    visited = [set(), set()]
    counts = Counter()
    digest = hashlib.sha256()
    for case, pre in scenarios():
        x, y = [interpret(img, code, case) for code in (a, b)]
        assert effect(x) == effect(y), (case, x['events'], y['events'])
        for seen, run in zip(visited, (x, y)):
            seen.update(addr for addr in run['seen'] if addr >= BASE)
        n = len(case['elems']) if not case['cap_none'] and case['sec'] else 0
        assert x['reads'] == [(32*j+k, sz) for j in range(n) for k, sz in [(24, 4), (8, 8), (16, 8), (0, 8)]]
        assert y['reads'] == [(32*j+k, sz) for j in range(n) for k, sz in [(0, 8), (24, 4), (8, 8), (16, 8)]]
        counts['rows_read'] += n
        for event in x['events']:
            counts[event[0]] += 1
            if event[0] in ('row', 'fallback') and event[-1] == 0:
                counts['zero_'+event[0]] += 1
        line, result, events = prior.case(case, pre, x)
        digest.update((json.dumps([line, x['events'], x['reads'], y['reads'], result, events])+'\n').encode())
        if case['key'] == 0 and case['sec'] in (7, 100, U-15, U) and n in (1, 3):
            samples.append([case['sec'], case['elems'], x['events'], x['reads'], y['reads']])
        lines.append(line)
        expected.append(result)
        hooks.append(events)
    run = subprocess.run([fixture], input='\n'.join(lines)+'\n', capture_output=True, text=True, check=True)
    assert run.stdout.splitlines() == expected
    native = []
    for row in run.stderr.splitlines():
        if row == f'case {len(native)}':
            native.append([])
        elif row.startswith('report '):
            marker, arg, line = row.split()
            assert arg == '0'
            native[-1].append(prior.HOOKS[sites[int(line)]])
        else:
            assert row.startswith('fee UnsignedAdd overflow at '), row
            native[-1].append('UnsignedAdd')
    assert native == hooks
    print('native indexed ledger and two static traces:', len(lines), 'vectors,', sum(map(len, hooks)), 'reports')
    print('outer calls and row reads', dict(counts))
    changes = []
    for name, raw, code in [('target', original, a), ('rust', body, b)]:
        branches = [i for i in code if i.va > BASE+0x380 and i.op == 'jb']
        assert len(branches) == 3
        for j, i in enumerate(branches):
            # Replace unsigned below with below-or-equal at each of the two
            # cutoff guards and the subtraction guard independently.
            sample = ref.scenario(cap_none=False, sec=7, elems=(((101000 if j < 2 else 100000), 3),))
            ok = interpret(img, code, sample)
            offset = i.va - BASE + (i.size == 6)
            bad = bytearray(raw)
            assert bad[offset] in (0x72, 0x82)
            bad[offset] += 4
            wrong = interpret(img, instructions(bytes(bad)), sample)
            assert ok['events'] != wrong['events'] and ok['cells'] != wrong['cells']
            changes.append([name, hex(i.va), sample['elems'], ok['events'], wrong['events']])
    print('branch changes rejected', len(changes))
    missing = [[hex(i.va) for i in code if i.va >= BASE and i.va not in seen]
               for code, seen in zip((a, b), visited)]
    assert missing == [['0x3c1b230'], ['0x3c1b217']], missing
    print('visited distributor instructions', list(map(len, visited)), 'missing', missing)
    return dict(cases=len(lines), reports=sum(map(len, hooks)), counts=dict(counts), missing=missing,
                examples=samples, mutations=changes, transcript=digest.hexdigest(),
                native_stdout=hashlib.sha256(run.stdout.encode()).hexdigest())
