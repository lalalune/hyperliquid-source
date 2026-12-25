from pathlib import Path
import sys
import subprocess
sys.path.insert(0, str(Path(__file__).resolve().parent.parent/'encoder-collector-return'))
import check as target
from check import x, record, image, base, run

class LayoutTrace(target.Trace):
    def __init__(self, *args):
        super().__init__(*args)
        start = self.m.run
        mem = self.mem
        def index(ptr, count):
            if count:
                assert ptr not in ids
                ids.append(ptr)
            for p in range(ptr, ptr+32*count, 32):
                if mem.read(p, 4) in (1, 3, 4):
                    index(mem.read(p+16, 8), mem.read(p+24, 8))

        def trace(*args):
            step = self.m.step
            def watch(ins):
                if ins.va == 0x169e4a2:
                    index(self.m.regs[x.RBX], self.m.regs[x.R14])
                    before.append(len(self.frees))
                if ins.va == 0x169c7c0:
                    visits.append(self.m.regs[x.RDI])
                return step(ins)
            self.m.step = watch
            return start(*args)
        self.m.run = trace

target.Trace = LayoutTrace

def observe(key, patch=None):
    ids.clear()
    visits.clear()
    before.clear()
    frees = run(key, patch)[3][before[0]:]
    return ''.join(f' {ids.index(p)}/{size}' for p, size in frees)


def descriptor(key):
    data = iter(bytes.fromhex(key))
    fields = []
    def node(t):
        n = next(data)+256*next(data)
        fields.extend([t, n if t < 7 else 0, n if t >= 7 else 0])
        for _ in range(n):
            if t >= 7:
                node(next(data))
            else:
                next(data)
    count = 0
    for tag in data:
        node(tag)
        count += 1
    return ' '.join(map(str, [count]+fields))

ids, visits, before = [], [], []
record([0x169e350, 0x169c7c0], 0x47b770, 5)
keys = [line.split(' ')[1] for line in
        (base/'encoder-nested-sequences/offline.log').read_text().splitlines()
        if line.startswith('0x')]
expected = []
for key in keys:
    out = observe(key)
    assert len(out.split()) == len(ids)
    expected.append(out)
    print(descriptor(key), ids, visits, '=>', repr(out))
for va in (0x169e4be, 0x169c7fd, 0x169c816):
    changed = observe(keys[3], {va: 0 if va != 0x169c816 else 4})
    assert changed != expected[3]
    print('mutation', hex(va), changed)
for exe in sys.argv[1:3]:
    result = subprocess.check_output([exe], text=True,
        input=''.join(descriptor(k)+'\n' for k in keys)).splitlines()
    bad = [(i, a, b) for i, (a,b) in enumerate(zip(expected, result, strict=True)) if a!=b]
    print(exe, len(result), 'mismatches', len(bad), bad[:3])
    for i, row in enumerate(result):
        print(i, repr(row))
    assert len(result) == 72 and len(bad) == (61 if "--baseline" in sys.argv else 0)
