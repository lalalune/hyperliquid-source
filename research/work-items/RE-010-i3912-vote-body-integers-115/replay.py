#!/usr/bin/env python3
"""Feed both writer corpora to #115 and distinguish rejected inputs from canonicalization."""
from collections import Counter
import hashlib
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
PACKETS = HERE.parent
sys.path.insert(0, str(PACKETS / 'RE-010-i3912-written-action-bodies'))
from order import W, read, write

TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CORPUS = PACKETS / 'RE-005-node115-global-votes/records.tsv'


def changed(value, path=''):
    kind, body = value
    if kind == 'raw':
        return
    for i, child in enumerate(body):
        if kind == 'map':
            if i % 2 == 0:
                continue
            key = body[i - 1][1]
            start = 1 if key[0] < 0xc0 else 2
            field = key[start:].decode()
            name = f'{path}.{field}' if path else field
        else:
            if i > 2:
                continue
            name = f'{path}[{i}]'
        tag, data = child
        if tag != 'raw':
            yield from changed(child, name)
        elif data[0] in range(128) or 0xcc <= data[0] <= 0xcf:
            for n in [0, 1]:
                body[i] = ('raw', bytes([n]))
                yield name, n
            body[i] = child


def store(file, rows):
    data = '\n'.join(rows) + '\n'
    if '--write' in sys.argv:
        file.write_text(data, encoding="utf-8")
    W.need(file.read_text(encoding="utf-8") == data, f'{file.name} differs')


def main():
    image = W.X.load_image()
    W.need(hashlib.sha256(image.blob).hexdigest() == TARGET, 'wrong target')
    print(TARGET, flush=True)
    rows = ['word\tcase\ttag\twritten\tnamed']
    seeds = {}
    counts = Counter()
    for line in CORPUS.read_text(encoding="utf-8").splitlines()[1:]:
        word, case, compact, named, *_ = line.split('\t')
        c, m = bytes.fromhex(compact), bytes.fromhex(named)
        a = W.run(image, m)
        b = W.run(image, c)
        W.need(a == b, f'input mode mismatch {word} {case}')
        tag, written, form = a
        same = written == b'\0' + c and form == m
        counts['same' if same else hex(tag)] += 1
        rows.append('\t'.join([word, case, hex(tag), '=' if same else written.hex() or '-', '=' if same else form.hex() or '-']))
        if tag == W.V.OK:
            obj, end = read(form, 0)
            assert end == len(form)
            for path, n in changed(obj):
                if (path, n) not in seeds:
                    seeds[path, n] = write(obj)
    store(HERE / 'reader.tsv', rows)
    print(len(rows) - 1, 'pairs', dict(counts), flush=True)
    probes = ['path\tn\tinput\ttag\twritten\tnamed']
    totals = Counter()
    for (path, n), raw in seeds.items():
        tag, written, form = W.run(image, raw)
        probes.append('\t'.join([path, str(n), raw.hex(), hex(tag), written.hex() or '-', form.hex() or '-']))
        totals[hex(tag)] += 1
    store(HERE / 'probes.tsv', probes)
    print(len(probes) - 1, 'probes', dict(totals), flush=True)


if __name__ == '__main__':
    main()
