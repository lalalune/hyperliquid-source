"""Compare the native archive submission loop with the #115 interpreter at batch put."""
import argparse
from collections import Counter
from hashlib import sha256
import gzip
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ORACLE = 'a78633bcfd160b4649e2a08dba2a2404af0f56b9116fe6152c8570bcc320baf8'


def require(test, reason):
    if not test:
        raise ValueError(reason)


def oracle():
    raw = (HERE.parent / 'RE-009-i3910-pair23-B-archive-submit' / 'records.json').read_bytes()
    require(sha256(raw).hexdigest() == ORACLE, 'different interpreter export')
    data = json.loads(raw)
    require(data['target'] == TARGET, 'wrong binary')
    rows = []
    for event, vector in enumerate(data['vectors']):
        require(len(vector['writes']) == vector['txs'] + 2, 'event length')
        for pos, (key, value) in enumerate(vector['writes']):
            failed = pos + 1 in vector['fail']
            rows.append((event, pos, bytes.fromhex(key), bytes.fromhex(value),
                         int(failed), bytes.fromhex(vector['message'])))
    return rows


def decode(raw):
    rows = []
    for line in raw.splitlines():
        label, event, pos, key, value, error, msg = line.decode('ascii').split(' ')
        require(label == 'batch', 'unexpected trace line')
        rows.append((int(event), int(pos), bytes.fromhex(key), bytes.fromhex(value),
                     int(error), bytes.fromhex(msg)))
    return rows


def compare(expected, rows):
    require(len(expected) == len(rows), 'different number of attempted writes')
    for i, (a, b) in enumerate(zip(expected, rows)):
        require(a == b, f'entry {i} differs from event {a[0]} write {a[1]}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('trace', type=Path, nargs='?', default=HERE / 'trace.log.gz')
    args = parser.parse_args()
    require(sha256((ROOT / 'artifacts/node/115/hl-node').read_bytes()).hexdigest() == TARGET, 'ELF')
    raw = args.trace.read_bytes()
    if args.trace.suffix == '.gz':
        raw = gzip.decompress(raw)
    expected = oracle()
    rows = decode(raw)
    compare(expected, rows)
    counts = Counter(key[:2] for _, _, key, _, _, _ in rows)
    require(counts == {b'En': 119, b'Et': 600, b'Eb': 119}, 'write counts')
    require(sum(row[4] for row in rows) == 240, 'failure count')
    # Mutate one item in each column, transpose writes, lose the final block
    # and simulate an early exit after the first failed submission.
    bad = []
    for col in range(6):
        row = list(rows[3])
        row[col] = row[col] + b'!' if isinstance(row[col], bytes) else row[col] ^ 1
        bad.append(rows[:3] + [tuple(row)] + rows[4:])
    first = next(i for i, row in enumerate(rows) if row[4])
    bad.extend((rows[:3] + rows[3:5][::-1] + rows[5:], rows[:-1],
                rows[:first+1] + rows[first+2:]))
    for trial in bad:
        try:
            compare(expected, trial)
        except ValueError:
            continue
        raise ValueError('corrupt trace accepted')
    print('node115', TARGET)
    print('interpreter export', ORACLE)
    print('trace', sha256(raw).hexdigest())
    print('119 events, 838 ordered attempts, 240 injected failures, 0 mismatches')
    print('119 En, 600 Et, 119 Eb with fixture payload, 9 corrupt traces rejected')


if __name__ == '__main__':
    main()
