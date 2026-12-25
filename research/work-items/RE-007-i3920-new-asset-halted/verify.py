#!/usr/bin/env python3
"""RE-007 #3920: is a new asset of a HIP-3 DEX halted in node #115?

Offline only. The pinned ELF bytes run in the shared interpreter tools/x86_115.py;
the captured node is never executed. The harness is that of RE-007-i3920-set-oracle:
the target's own constructor and asset step make the DEX `xyz` with four assets. Each
vector then runs a sequence on that row:

  halt COIN, live COIN   raw 3 (haltTrading) through the deploy dispatcher 0x2c47660
  disable                raw 14 (disableDex) through the same dispatcher
  register               one more asset through the asset step 0x38b3f90 and the commit

and records the result, the set at row +0x4c8, the time of the last settlement at
+0x450 and the disabled byte at +0x468 after each step. The stake check 0x2c59480 of
`live` is a stub that is always satisfied. `halt`, `live` and `disable` also run through
the two other copies of the dispatcher, 0x55aca20 and 0x55b2720.

    python3 -B research/work-items/RE-007-i3920-new-asset-halted/verify.py [--write]
"""
import argparse
import hashlib
import importlib.util
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location('set_oracle', HERE.parent / 'RE-007-i3920-set-oracle' / 'verify.py')
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)
X, E, IMG = base.X, base.E, base.IMG
ORACLE = HERE / 'oracle.tsv'

CONTROLS = [
    ({0x446c0b7 + i: 0x90 for i in range(5)}, 'the asset step does not insert (call 0x3709480 at 0x446c0b7)'),
    ({0x2bee817: 0x85}, 'membership test of a halt, je -> jne (0x2bee816)'),
    ({0x2c4b086: 0x02}, 'disableDex writes 2 (0x2c4b080)'),
]
DAY = '2026/100/'
VECTORS = [
    ('disable-new', ['0 disable']),
    ('halt-new', ['0 halt B', '1 halt TEST', '2 disable']),
    ('live-one', ['0 live B', '1 disable', '2 halt B', '3 disable']),
    ('halt-again', ['0 live B', '1 halt B', '2 halt B', '300 halt B', '301 halt B', '302 halt TEST', '303 disable']),
    ('halt-again-live', ['0 live B', '1 halt B', '2 live B', '300 halt B', '301 halt B']),
    ('halt-two', ['0 live B', '0 live C', '1 halt B', '2 halt C', '3 disable', '301 halt C', '302 disable']),
    ('register-later', ['0 live TEST', '0 live B', '0 live C', '0 live D', '1 register', '2 disable', '3 live E', '4 halt E']),
    ('all-live', ['0 live TEST', '0 live B', '0 live C', '0 live D', '1 disable', '2 live B']),
    ('disabled', ['0 disable', '1 live B', '2 halt B', '3 disable']),
    ('unknown', ['0 halt Q', '1 live Q']),
]


class Harness(base.Exchange):
    def action(self, tag, coin, flag):
        action = self.zero(0xa0)
        self.mem.write(action, 1, tag), self.mem.write(action + 1, 1, flag)
        self.string(action + 8, coin.encode())
        return self.call(action, base.OWNER)[0]

    def facts(self):
        halted = ' '.join(str(a % 10000) for a in self.tracked(self.row)) or '-'
        return '%s | %s | %d' % (halted, base.show(self.mem.bytes_at(self.row + 0x450, 12)), self.mem.read(self.row + 0x468, 1))

    def sequence(self, steps):
        self.mem.heap[:], self.cursor, self.live = self.base[0], self.base[1], dict(self.base[2])
        out = [self.facts()]
        for step in steps:
            second, what, *coin = step.split()
            self.mem.put_bytes(self.ctx + 0x60, base.words(DAY + '%s.000000000' % (3600 + int(second))))
            if what == 'register':
                case, (a,) = E.scenario([E._a(b'xyz:E', px=b'7', szd=2)])
                status = {'0x1a2': 'ok'}.get(self.existing(case, self.k, a)['asset'], 'refused')
            elif what == 'disable':
                status = self.action(14, 'xyz', 0)
            else:
                status = self.action(3, 'xyz:' + coin[0], int(what == 'halt'))
            out.append('%s ~ %s' % (status, self.facts()))
        return ' ;; '.join(out)


def derive(patches=None, safe=False, entry=base.DISPATCH):
    h, out = Harness(patches), []
    h.entry, h.gap = entry, base.COPIES.get(entry, 0)
    for check in (0x55cfa30, 0x55cf5d0):        # the stake check 0x2c59480 of the two copies
        h.stub(check, lambda vm: vm.memory.write(vm.regs[X.RDI], 2, 0x1a2))
    for label, steps in VECTORS:
        try:
            result = h.sequence(steps)
        except (X.Halt, X.EvidenceError, X.Panicked, E.Panic) as err:
            if not safe:
                raise
            result = 'halt: %s' % err
        out.append((label, ', '.join(steps), result))
    return out, h


def render(rows):
    head = ['# DEX xyz with the assets TEST, B, C and D, numbered 0 to 3; `register` adds E',
            '# vector\tsecond and step\tstate before ;; result ~ state, per step; a state is: halted | last settlement | disabled byte']
    return '\n'.join(head + ['\t'.join(r) for r in rows]) + '\n'


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('--write', action='store_true', help='rewrite oracle.tsv')
    args, failures = ap.parse_args(), []
    for va in (0x446c0b7, 0x3709480, 0x2bee760, 0x2c47660):
        start, end = IMG.fde(va)[:2]
        body = bytes(IMG.blob[IMG.offset(start):IMG.offset(start) + end - start])
        print('body %#x..%#x sha256 %s' % (start, end, hashlib.sha256(body).hexdigest()))
    rows, h = derive()
    for label, steps, result in rows:
        print('%-16s %s' % (label, ' ;; '.join(result.split(' ;; ')[1:])))
    print('%d sequences, %d steps' % (len(rows), sum(len(s) for _, s in VECTORS)))
    for patches, what in CONTROLS:
        other, _ = derive(patches, safe=True)
        changed = [a[0] for a, b in zip(rows, other) if a != b]
        print('control %-64s %2d/%d sequences change (%s)' % (what, len(changed), len(rows), ', '.join(changed[:4])))
        if not changed:
            failures.append('control %s not detected' % what)
    for entry in base.COPIES:
        same = derive(safe=True, entry=entry)[0] == rows
        print('dispatcher copy %#x: %s' % (entry, 'the same %d sequences' % len(rows) if same else 'DIFFERENT'))
        if not same:
            failures.append('copy %#x differs' % entry)
    text = render(rows)
    if args.write:
        ORACLE.write_text(text)
    elif not ORACLE.exists() or ORACLE.read_text() != text:
        failures.append('oracle.tsv differs from the re-derived one')
    print('oracle.tsv sha256 %s' % hashlib.sha256(text.encode()).hexdigest())
    if failures:
        print('\n'.join('FAIL ' + f for f in failures))
        sys.exit(1)
    print('OK: oracle.tsv re-derived from #115 bytes')


if __name__ == '__main__':
    main()
