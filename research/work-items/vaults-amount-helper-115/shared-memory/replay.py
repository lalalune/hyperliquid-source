"""#115 shared address space from the amount entry to direct conversion."""
from collections import Counter
from itertools import product
from pathlib import Path
import runpy
import vault_amount_helper115 as v
import vault_base_conversion115 as c

here = Path(__file__).resolve().parent
util = runpy.run_path(str(here.parent/'address-bonus/replay.py'))
total = util['total']
image = total['conv']['image']
builds = util['builds']
builds.__globals__['here'] = here
print(v.SHA256)
for pc in [v.FEE, c.LOOP, c.RANGE, c.CALLEE]:
    print('FDE', *map(hex, image.exact_fde(pc)))
for slot, dest in [(v.SLOT_BASE, c.LOOP), (c.SLOT_CALLEE, c.CALLEE),
                   (c.SLOT_EVENT, 0x4524e40)]:
    assert total['base']['rel'][slot][:2] == (8, dest)
    print(hex(slot), hex(dest))

hi = 2**63-1
key = bytes([1])*20
data = v.HEAP_BASE+0xb000
values = data+0x1000


class Shared(total['Joined']):
    def initialize(self, m):
        if m.regs[v.RDI] in (v.FLAG1, v.FLAG2):
            self.on_init(m)
        else:
            super().initialize(m)

    def unwrap(self, m):
        raise v.Panicked('unwrap')

    def fresh(self, case):
        super().fresh(case)
        m = self.machine
        mem = m.memory
        m.real |= {c.LOOP, c.CALLEE, c.RANGE}
        mem.statics.update({v.SLOT_BASE:c.LOOP, c.SLOT_CALLEE:c.CALLEE,
                            c.SLOT_UNWRAP:c.SLOT_UNWRAP})
        m.slots[c.SLOT_UNWRAP] = self.unwrap
        for i in range(15):
            mem.statics[v.DEFAULT1+8*i] = 8 if i in (1, 6) else 0
        mem.write(v.SELF+0x150, 8, values)
        mem.write(v.SELF+0x158, 8, 2)
        mem.write(values+32, 8, self.price)
        mem.write(values+128, 8, hi+1 if self.fault == 2 else 5)
        items = [(0, c.row_value()), (10000, c.row_value(1, 1, 17)),
                 (20000, c.row_value()),
                 (30002 if self.fault == 1 else 30001,
                  c.row_value(0, 0 if self.fault == 3 else 3, 0, 2))]
        if self.shape:
            header = [v.NICHE, data, 0, 4]
            mem.write(data+0x322, 2, 4)
            mem.write(data+0x2c0, 8, 0)
            for i, (k, row) in enumerate(items):
                mem.write(data+0x2c8+8*i, 8, k)
                c.Harness.put_row(self, data+64*i, row)
        else:
            header = [5, data, 3, 4]
            for i, (k, row) in enumerate(items):
                at = data+72*((3+i)%5)
                mem.write(at, 8, k)
                c.Harness.put_row(self, at+8, row)
        for i, x in enumerate(header):
            mem.write(self.cell_at+8*i, 8, x)
        mem.write(self.cell_at+72, 8, case.cell)
        return bytes(mem.heap[:v.USED])

    def setup(self, start, held, shape, fault, price):
        self.params = 3, 2, 0, 101, 10**14
        self.shape, self.fault, self.price = shape, fault, price
        self.machine.seen.clear()
        return v.Case('shared', key, start, 0, 3, v.Store('deque', [(0, held)], 1, 0),
                      v.Store('deque'), 3, v.Store('tree'), 0, 0, 0, (1, 0), (1, 0))

    def outcome(self, case):
        try:
            raw, log = self.run(case)
            if raw[0] == 'ret':
                end = str(v.signed(raw[1]))
            elif raw[1] == 'unwrap':
                end = 'InvalidProduct'
            else:
                assert log[-1] == ('bounds', 2, 2)
                m = self.machine
                a,b,d,e = [m.memory.read(m.regs[v.RAX]+8*i,8) for i in range(4)]
                end = f'bounds 2 {v.signed(a)} {b} {d} {v.signed(e)}'
        except v.Halt as e:
            assert str(e).startswith('division by zero at'), e
            end = 'ZeroDivisor'
        assert {c.LOOP, c.CALLEE} <= self.machine.seen
        sites = {c.LOC_SIGNED:'S', c.LOC_UNSIGNED:'U', c.LOC_CALLEE:'O'}
        trace = '-'
        state = ''
        for event in self.log:
            if event[0] == 'overflow':
                trace += 'T' if len(state)==3 else sites[event[1]]
            elif event[0] in ('init','once'):
                state += '1'
        return f'{trace} {state.ljust(3,"0")} {end}'


if __name__ == '__main__':
    inputs, expected = [], []
    h = Shared(image)
    for row in product([0, hi, hi+1, 13], [0, 701, 2**64-1], range(2), range(4), [1, hi-17, hi-1, hi]):
        inputs.append(' '.join(map(str, row))+'\n')
        expected.append(h.outcome(h.setup(*row)))
    print(Counter(expected))
    builds(inputs, expected)
    class Shifted(Shared):
        def fresh(self, case):
            super().fresh(case)
            self.machine.memory.write(v.SELF+0x150, 8, values+8)
            return bytes(self.machine.memory.heap[:v.USED])

    bad = Shifted(image)
    changes = 0
    for line, want in zip(inputs, expected, strict=True):
        row = list(map(int, line.split()))
        changes += bad.outcome(bad.setup(*row)) != want
    lost = sum(' 100 ' in x and not x.startswith('- ') for x in expected)
    print('shifted values', changes, 'discarded prefix', lost)
    assert changes and lost
