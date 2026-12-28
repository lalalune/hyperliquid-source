"""Read oracle psro after #115 ggg. Only interpret pinned instructions."""
from pathlib import Path
import hashlib
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-010-i3912-global-hl-only-perps-115'))
from replay import cap, H, LAYOUTS, OUT, Rig, S, SHA, S_SIZE, VOTE, require, words, x

LONG = 'π' * 50
NAMES = ['A', 'B', 'C', LONG]


class Links(Rig):
    def vote(self, label, rows):
        handler, _, _, registry = LAYOUTS[label]
        self.begin()
        self.seen.clear()
        mem = self.memory

        def put(buf):
            addr = self.take(len(buf))
            mem.put_bytes(addr, buf)
            return addr

        def string(text):
            if text is None:
                return words(1 << 63, 0, 0)
            raw = text.encode()
            return words(len(raw), put(raw) if raw else 1, len(raw))

        def ring(entries):
            return words(len(entries), put(b''.join(entries)) if entries else 8, 0, len(entries))

        universe = b''.join(string(name) + words(prec << 40) for name, prec in zip(NAMES, [0, 2, 6, 4]))
        names = put(universe)
        house = bytearray(0x510)
        house[:24] = words(len(NAMES), names, len(NAMES))

        house[0x258:0x278] = ring([words(0, 1), words(2, 0)])
        at = put(bytes(house))
        state = bytearray(S_SIZE)
        state[registry:registry+24] = words(1, at, 1)
        pairs = [(1, 0), (2, 0), (1, 2), (1, 0), (4, 0), (5, 0)]
        tokens = [('USD', []), ('X', [2, 3, 0]), ('Y2', [1]), ('NOPAIR', []),
                  ('SPEC', [4]), ('OUT', [5]), ('X', [])]
        pair_data = b''.join(words(base, quote, 0, 0) for base, quote in pairs)
        token_data = bytearray(0x158*len(tokens))
        for i, (name, links) in enumerate(tokens):
            t = 0x158*i
            token_data[t+0x30:t+0x48] = string(name)
            token_data[t+0x50:t+0x68] = words(len(links), put(words(*links)) if links else 8, len(links))
        state[0x90:0xa8] = words(len(pairs), put(pair_data), len(pairs))
        state[0xa8:0xc0] = words(len(tokens), put(bytes(token_data)), len(tokens))
        state[0x290:0x2a8] = words(put(words(0,4)+bytes(82)+b'\1\0'+bytes(4)),0,1)
        state[0xd8:0xf0] = words(1,put(words(0,5,17)),1)
        mem.put_bytes(S, bytes(state))
        mem.put_bytes(VOTE, words(120) + ring([string(key) + string(value) for key, value in rows]))
        mem.put_bytes(OUT, bytes(0x70))
        self.run(handler, {x.RDI: OUT, x.RSI: VOTE, x.RDX: S})
        status = mem.read(OUT, 2)
        require({'A': 0x2bf9e20, 'B': 0x54de500, 'C': 0x54dda00}[label] in self.seen, 'handler')
        require((0x38bbd70 in self.seen) == (status == 0x1a2), 'merge on error or missing merge')
        require(mem.bytes_at(S, S_SIZE) == state and mem.bytes_at(at, 0x258) == house[:0x258]
                and mem.bytes_at(at+0x278, 0x298) == house[0x278:]
                and mem.bytes_at(names, len(universe)) == universe, 'unrelated write')
        capacity, p, head, length = struct.unpack('<4Q', mem.bytes_at(at+0x258, 32))
        require(length <= capacity <= 64, 'unexpected map layout')
        values = [struct.unpack('<QQ', mem.bytes_at(p + 16*((head+j) % capacity), 16))
                  for j in range(length)]
        require(len(dict(values)) == length, 'duplicate asset')
        return [hex(status), ','.join(f'{key}={v}' for key, v in sorted(values)) or '-']


CASES = [
    'A=-,B=SPEC', 'C=Y2,B=OUT', 'A=Y2,C=X', 'A=X,C=-,B=Y2',
    '-', 'A=-', 'B=-', 'A=-,C=-', 'A=X,C=Y2', 'B=Y2,A=-,C=X', 'A=X,A=Y2',
    'A=X,A=-', 'A=-,A=X', 'A=X,B=bad', 'B=X,C=Q', 'C=-,B=X,Z=-',
    'Z=-', 'Z=bad', 'a=X', 'A=bad,Z=X', 'B=Y2,A=X,C=X',
    LONG+'=X', LONG+'a=-', 'A=X,'+LONG+'a=X', 'Z='+'W'*101, 'Z=-*10000', 'Z=-*10001',
]
CASES += ['A='+v for v in ('', 'X', 'Y2', 'X22', 'X1Y', '1', '2X', '0X0', 'B0', 'x', 'Y',
    'USD', 'NOPAIR', 'SPEC', 'OUT', 'ABCDEF', 'ABCDEFG', 'ABCDE9', 'π', 'Xπ', 'A'*101)]
def inputs(spec):
    if spec == '-':
        return []
    if '*' in spec:
        # Deliberately constructed native rows. Only count and the first key matter.
        count = int(spec.split('*')[1])
        return [('Z', None)] + [('A', None)] * (count - 1)
    return [(k, None if v == '-' else v) for k, v in (pair.split('=') for pair in spec.split(','))]



def main():
    image = x.load_image(expected=SHA)
    print(SHA)
    cap.USED = x.HEAP_SIZE
    rig = Links(image)
    table = ['changes\tstatus\tpsro']
    for spec in CASES:
        outputs = [rig.vote(label, inputs(spec)) for label in LAYOUTS]
        require(outputs[0] == outputs[1] == outputs[2], (spec, outputs))
        table.append('\t'.join((spec, *outputs[0])))
    print(len(CASES), 'cases on each of', len(LAYOUTS), 'executors')
    data = ('\n'.join(table)+'\n').encode()
    path = HERE / 'links.tsv'
    if sys.argv[1:] == ['--write']:
        path.write_bytes(data)
    require(data == path.read_bytes(), 'different results')
    print(hashlib.sha256(data).hexdigest())
    for site, size, spec in [(0x2bf9ea0, 2, 'Z=-'), (0x2bfa0f1, 6, 'A=-'),
                             (0x2bfa2d7, 2, 'A=X'), (0x2bfa30a, 2, 'A=SPEC')]:
        branch, = H.jcc_sites(image, site, site + size)
        changed = Links(image, H.flip(image, branch))
        rows = inputs(spec)
        require(changed.vote('A', rows) != rig.vote('A', rows), 'unchanged result')
        print(f'{site:#x} reversed branch changed {spec}')


if __name__ == '__main__':
    main()
