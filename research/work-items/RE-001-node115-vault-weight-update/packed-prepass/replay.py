"""Follow the weight change to the snapshot join, including nested amount calls."""
from collections import Counter
from itertools import product
from pathlib import Path
import runpy

here = Path(__file__).resolve().parent
prev = runpy.run_path(str(here.parents[1]/'vaults-amount-helper-115/shared-memory/replay.py'))
v, c, image, hi = (prev[x] for x in ('v', 'c', 'image', 'hi'))
builds = prev['builds']
builds.__globals__['here'] = here
entry, join = 0x44ad9e0, 0x44add10
if not (image.exact_fde(entry) == (entry, 0x44ae31f)):
    raise AssertionError()
print('FDE', *map(hex, image.exact_fde(entry)))
owner = v.HEAP_BASE+0xd000
root = owner+0x200


class Joined(Exception):
    pass


class Weight(prev['Shared']):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        m = self.machine
        m.real |= {v.FEE}
        step = m.step

        def observe(row):
            if row.va == join:
                raise Joined
            if row.va == 0x44a94a3:
                self.settling = True
            if row.va == v.FEE:
                self.settling = False
                if not (m.regs[v.RDI] == v.CTX):
                    raise AssertionError()
                k = m.memory.bytes_at(m.regs[v.RSI], 20)
                if not (k == bytes([k[0]])*20):
                    raise AssertionError()
                self.path += str(k[0])
            return step(row)

        m.step = observe

    def on_overflow(self, m):
        super().on_overflow(m)
        if self.path and self.settling and m.regs[v.RSI] == v.LOC_TOTAL:
            self.log[-1] = ('settlement',)

    def one(self, start, held, shape, fault, price, initial, delta, mode, who, n):
        self.fresh(self.setup(start, held, shape, fault, price))
        m = self.machine
        mem = m.memory
        mem.put_bytes(self.store2_at+v.MAP_KEY_AT[v.MAP2], bytes([2 if held == 701 else 1])*20)
        mem.put_bytes(owner+0x8c, bytes([who])*20)
        for i, x in enumerate([mode, root if n else 0, 0, n]):
            mem.write(owner+8*i, 8, x)
        mem.write(root, 8, 0)
        mem.write(root+0xe6, 2, n)
        for i in range(n):
            mem.put_bytes(root+8+20*i, bytes([i])*20)
        self.path = ''
        try:
            m.run(entry, {v.RDI:owner, v.RDX:delta, v.RCX:initial, v.R9:v.CTX})
            raise AssertionError('missed snapshot join')
        except Joined:
            end = 'join'
            want = max(-hi-1, min(hi, v.signed(initial)+v.signed(delta)))
            if not (v.signed(m.regs[v.RBX]) == want and m.regs[v.RAX] == max(want, 0)):
                raise AssertionError()
        except v.Panicked as e:
            end = self.path[-1]+' '+str(e)
        except v.Halt as e:
            if not (str(e).startswith('division by zero at')):
                raise AssertionError(e)
            end = self.path[-1]+' divide'
        sites = {c.LOC_SIGNED:'S', c.LOC_UNSIGNED:'U', c.LOC_CALLEE:'O', 0x648b9c0:'C'}
        trace = '-'
        init = []
        for event in self.log:
            if event[0] == 'overflow':
                trace += sites[event[1]] if init else 'W'
            elif event[0] == 'settlement':
                trace += 'T'
            elif event[0] != 'bounds':
                init.append(event)
        if not (init == [('init', v.FLAG1), ('init', v.FLAG2), ('once',)][:len(init)]):
            raise AssertionError(init)
        return f'{trace} {("1"*len(init)).ljust(3,"0")} {end}'


h = Weight(image)
inputs, expected, paths = [], [], Counter()
for held, start, shape, fault, price, (initial, delta), (mode, who, n) in product(
        [701, 702], [0, hi], range(2), range(4), [1, hi],
        [(hi, 1), (0, 2), (hi+1, 2**64-1), (1, 0)],
        [(2, 3, 3), (2, 3, 1), (2, 1, 0), (258, 3, 3), (2, 2, 2)]):
    row = start, held, shape, fault, price, initial, delta, mode, who, n
    out = h.one(*row)
    inputs.append(' '.join(map(str, row))+'\n')
    expected.append(out)
    paths[h.path, out.split()[-1]] += 1
print(paths)
print(Counter(expected))
builds(inputs, expected)
for pc, old, new in [(0x44ada2a, 0x8e, 0x8c), (0x44ada5b, 2, 3)]:
    if not (image.blob[image.offset(pc)] == old):
        raise AssertionError()
    bad = Weight(image, {pc:new})
    changes = 0
    for line, want in zip(inputs, expected, strict=True):
        changes += bad.one(*map(int, line.split())) != want
    if not (changes):
        raise AssertionError()
    print(hex(pc), hex(old), '->', hex(new), changes, 'changed')
