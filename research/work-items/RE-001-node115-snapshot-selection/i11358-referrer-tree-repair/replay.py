"""Static composition of #115 append, border repair and consuming traversal."""
from contextlib import redirect_stdout
from copy import deepcopy
from io import StringIO
from pathlib import Path
from runpy import run_path
from subprocess import check_output

here = Path(__file__).resolve().parent
drain = here.parent/'i11358-referrer-tree-drain'
with redirect_stdout(StringIO()) as log:
    d = run_path(str(drain/'replay.py'))
    if not (log.getvalue() == (drain/'trace.txt').read_text()):
        raise AssertionError()
print('drain trace verified',d['total'])
g = run_path(str(here.parent/'i11358-referrer-tree-growth/replay.py'))
BASE = g['BASE']
if not (BASE == d['BASE']):
    raise AssertionError()
g['show'](0x1cdf1c7,0x1cdf560)
slots = {0x64df508:'memcpy@GLIBC_2.14',0x64df568:'memmove@GLIBC_2.2.5'}
rel = check_output(['readelf','-rW','artifacts/node/115/hl-node'],text=True)
for a, name in slots.items():
    line, = [s for s in rel.splitlines() if s.startswith(f'{a:016x} ')]
    if not (line.split()[2:] == ['R_X86_64_GLOB_DAT','0000000000000000',name,'+','0']):
        raise AssertionError()
    print(line)


class Border(g['Tree']):
    def call(self, slot, reg):
        if slot not in slots:
            return super().call(slot,reg)
        dst,src,n = (reg[k] for k in ('rdi','rsi','rdx'))
        if slot == 0x64df508:
            if not (abs(dst-src) >= n):
                raise AssertionError()
        if not (0 <= n <= 280):
            raise AssertionError()
        self.put(dst,self.get(src,n),n)
        reg['rax'] = dst

    def finish(self, count, program):
        self.flow(0x1cdf1c7,0x1cdf54e,{},program)
        self.check(count,repaired=True)

    def spine(self):
        p = self.get(BASE)
        lengths = []
        for level in range(self.get(BASE+8),-1,-1):
            n = self.get(p+846,2)
            lengths.append(n)
            if level:
                p = self.get(p+848+8*n)
        return lengths

    def drain(self, count, failure):
        # Project actual fields. Keep the expected row sequence independent
        # of the iterator's choice of node and slot.
        mem = {BASE+j:self.get(BASE+j) for j in (0,8,16)}
        addresses = {}
        expected = []

        def visit(p):
            size = self.nodes[p]
            length = self.get(p+846,2)
            mem[p] = self.get(p)
            mem[p+844] = self.get(p+844,2)
            mem[p+846] = length
            for j in range(length+1):
                if size == 944:
                    edge = p+848+j*8
                    mem[edge] = self.get(edge)
                    visit(mem[edge])
                if j < length:
                    addr = p+8+56*j
                    ordinal = len(addresses)
                    addresses[addr] = self.get(addr,56)
                    guard = failure is not None and ordinal > failure
                    expected.append(('guard' if guard else 'normal',addr))
            expected.append(('release',p,size,0))

        visit(mem[BASE])
        actual = d['walk'](mem,failure,d['code'])
        if not (actual == expected):
            raise AssertionError()
        values = [addresses[e[1]] for e in actual if e[0]!='release']
        if not (values == [g['row'](i)[1] for i in range(count)]):
            raise AssertionError()


sizes = {11,12,13,17,23,24,64,65,66,71,72,143,287,288,431,1727}
sizes.update(range(144,216))
sizes.update(range(1728,1735))
print('rows height nodes leaves last-length')
tree = Border()
cases = 0
for count in range(1,max(sizes)+1):
    tree.append(count-1)
    if count not in sizes:
        continue
    t = deepcopy(tree)
    if count == 148:
        sample = deepcopy(tree)
    prior = t.spine()
    t.finish(count,g['code'])
    if not (t.spine() == prior[:1]+[max(5,x) for x in prior[1:]]):
        raise AssertionError()
    if count in (65,144,148,149,1728):
        print('last path',count,prior,'->',t.spine())
    t.drain(count,None)
    cases += 1
    if count in (65,144,145,1728):
        for k in (0,5,count-7,count-6,count-1):
            t.drain(count,k)
            cases += 1
print('shapes',len(sizes),'drains',cases)


def verify(program):
    deepcopy(sample).finish(148,program)


g['reject'](verify,[(0x1cdf20d,-1,1),(0x1cdf255,-2,1),(0x1cdf28c,-1,8),
                    (0x1cdf38d,-4,4),(0x1cdf44f,-1,8),(0x1cdf4a7,-4,8),
                    (0x1cdf4de,2,8),(0x1cdf540,-2,1)])
