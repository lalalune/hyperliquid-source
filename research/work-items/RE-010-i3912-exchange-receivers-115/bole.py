"""RE-010 #3912. Read both #115 DD encodings and carry the ADL payload into each executor."""
from collections import Counter
import importlib.util
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
PACKETS = HERE.parent
sys.path.insert(0, str(PACKETS / 'RE-010-i3912-written-action-bodies'))
from order import W, X, read

spec = importlib.util.spec_from_file_location('adl', PACKETS / 'RE-010-node115-set-bole-adl/verify.py')
A = importlib.util.module_from_spec(spec)
spec.loader.exec_module(A)
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
LABELS = 'e r b btp P Ps mu f t dp du pmv pma pmu rl mbs adl ri'.split()


def decode(img, action):
    m, _ = W.BASE.machine(img)
    m.step_limit = 8_000_000
    mem = m.memory
    for slot, fake, hook in ((W.V.BCMP, 0xfeed1000, W.V.bcmp), (W.MEMCMP, 0xfeed1008, W.memcmp)):
        mem.statics[slot] = fake
        m.slots[fake] = m.calls[fake] = hook
    mem.statics[W.CPU] = 1
    mem.put_bytes(W.V.SRC, b'\0' + action)
    m.run(W.V.SELECT, {X.RDI: W.V.OUT, X.RSI: W.V.SRC, X.RDX: len(action) + 1, X.RCX: 1})
    W.need(mem.read(W.V.OUT, 8) != W.V.ERR, 'reader refusal')
    return mem


def unpack(node):
    kind, b = node
    if kind == 'map':
        return {unpack(k): unpack(v) for k, v in zip(b[::2], b[1::2], strict=True)}
    W.need(kind == 'raw', 'expected named input')
    if b[0] in (0xc0, 0xc2, 0xc3):
        return {0xc0: None, 0xc2: False, 0xc3: True}[b[0]]
    if b[0] < 128:
        return b[0]
    if 0xcc <= b[0] <= 0xcf:
        return int.from_bytes(b[1:], 'big')
    W.need(0xa0 <= b[0] <= 0xbf or b[0] == 0xd9, 'text')
    return b[2 if b[0] == 0xd9 else 1:].decode()


def check(mem, label, v):
    base = W.V.OUT

    def get(off, size=8):
        return mem.read(base + off, size)

    def word(off, expected, size=8):
        W.need(get(off, size) == expected, f'{label} +{off:#x} expected {expected} found {get(off, size)}')

    def text(off, s):
        if s is None:
            word(off, 1 << 63)
        else:
            raw = s.encode()
            word(off + 16, len(raw))
            W.need(not raw or mem.bytes_at(get(off + 8), len(raw)) == raw, f'{label} +{off:#x} text')

    def options(off, names):
        for i, name in enumerate(names):
            value = v[name]
            word(off + i*16, value is not None)
            if value is not None:
                word(off + i*16 + 8, value)

    if label == 'r':
        options(0, ['b', 's', 'ub', 'us'])
        text(0x40, v['l'])
        if v['y'] is None:
            text(0x58, None)
        else:
            for i, key in enumerate(['min_rate', 'max_rate', 'kink_rate', 'kink_utilization']):
                text(0x58 + i*24, v['y'][key])
        text(0xb8, v['Mp'])
        text(0xd0, v['mp'])
        word(0xe8, v['t'])
        return
    word(0, LABELS.index(label) + 2)
    if label == 'btp':
        options(8, ['c'])
        text(24, v['p'])
        text(48, v['P'])
        word(72, v['t'])
    elif label == 'rl':
        options(8, ['pmdl', 'pmln', 'ubgln', 'ubuln'])
        for off, field in [(72, 'pmbm'), (80, 'ubglm'), (88, 'ubulm')]:
            word(off, v[field] or 0)
    elif label == 't':
        text(8, v['a']['amount'])
        word(32, v['a']['token'])
        word(40, ['borrow', 'supply', 'repay', 'withdraw'].index(v['a']['operation']), 1)
        W.need(mem.bytes_at(base + 48, 20) == bytes.fromhex(v['u'][2:]), 'user')
    elif label in ('adl', 'ri'):
        word(8, v['t'])
        if label == 'adl':
            word(16, v['w'])
        else:
            word(16, v['s'], 1)
    elif label in ('b', 'f'):
        text(8, v)
    else:
        word(8, v, 1 if isinstance(v, bool) else 8)


class Bridge(A.Rig):
    def __init__(self, image, array):
        super().__init__(image)
        self.array = array
        self.payloads = {}
        self.calls = Counter()
        self.runs = 0

    def run(self, start, registers, *args, **kwargs):
        if start in A.HANDLERS:
            p = registers[X.RSI]
            t, w = (self.memory.read(p + off, 8) for off in (8, 16))
            if (t, w) not in self.payloads:
                def uint(n):
                    if n < 128:
                        return bytes([n])
                    width = next(k for k in range(4) if n < 1 << (8 << k))
                    return bytes([0xcc + width]) + n.to_bytes(1 << width, 'big')

                body = (b'\x92' + uint(t) + uint(w) if self.array else
                        b'\x82\xa1t' + uint(t) + b'\xa1w' + uint(w))
                raw = b'\x82\xa4type\xb0VoteGlobalAction\xa2DD\x81\xa3adl' + body
                decoded = decode(self.image, raw)
                self.payloads[t, w] = decoded.bytes_at(W.V.OUT, 24)
            data = self.payloads[t, w]
            W.need(data == self.memory.bytes_at(p, 24), 'ADL bridge')
            self.memory.put_bytes(p, data)
            self.expected = start, t, w
            self.runs += 1
        return super().run(start, registers, *args, **kwargs)

    def step(self, ins):
        if ins.va == A.ADL:
            start, t, w = self.expected
            W.need([self.regs[r] for r in (X.RSI, X.RDX, X.RCX)] == [A.STATE + 0x670, t, w], 'ADL args')
            self.calls[start] += 1
        return super().step(ins)


def main():
    img = X.load_image(expected=SHA)
    print('node #115', SHA, flush=True)
    counts = Counter()
    for row in (PACKETS / 'RE-005-node115-global-votes/records.tsv').read_text().splitlines()[1:]:
        word, case, compact, named, *_ = row.split('\t')
        if int(word) >= 20:
            continue
        raw = bytes.fromhex(named)
        tree, end = read(raw, 0)
        W.need(end == len(raw), 'trailing data')
        (label, value), = unpack(tree)['DD'].items()
        for data in (bytes.fromhex(compact), raw):
            mem = decode(img, data)
            check(mem, label, value)
            counts[label, mem.read(W.V.OUT, 8)] += 1
    W.need(set(LABELS) == {k for k, _ in counts} and sum(counts.values()) == 184, 'coverage')
    for (label, tag), count in sorted(counts.items(), key=lambda p: p[0][1]):
        print(f'DD.{label} word={tag} inputs={count}', flush=True)
    W.need(all(img.relative()[s] == v for s, v in A.SLOTS.items()), 'executor slots')
    for array in (False, True):
        rig = Bridge(img, array)
        rows = list(A.rows(rig))
        W.need([A.HEADER, *rows] == A.ROWS.read_text().splitlines(), 'ADL results')
        W.need(set(rig.calls) == set(A.HANDLERS), 'missing executor')
        print('array' if array else 'map', len(rig.payloads), 'bodies', len(rows), 'rows', rig.runs,
              'runs, 0x369be70 entries', {hex(k): n for k, n in rig.calls.items()}, flush=True)


if __name__ == '__main__':
    main()
