"""Verify the #115 table-reader snapshot and replay both earlier Zstd studies."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import argparse
import re
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CODE = Path('src/node115-db/src/block_reader/block_contents')
RAW = HERE.parent / 'RE-009-i3910-rawdict44'
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def checked(file, wanted):
    data = file.read_bytes()
    if sha256(data).hexdigest() != wanted:
        raise ValueError(f'digest mismatch for {file}')
    return data


def pins():
    lines = checked(HERE / 'INPUTS.sha256',
                    'd62c7a404537b4409039340bcfb20cc7e27461b73ee609b1c777cfe3886a1f63')
    return {Path(path): digest for digest, path in
            (line.split('  ') for line in lines.decode().splitlines())}


def raw_snapshot(src, out, expected):
    # Both previous replays authenticate their own complete input sets.
    delta = checked(HERE / 'trained.patch',
                    'f81d125fa33aa315beee26b2f28a7a5b4d4c9367da1ee1be80bd87c77b8a7a29')
    out.mkdir()
    scratch = out / CODE
    (scratch / 'zstd').mkdir(parents=True)
    for k in ('zstd.rs', 'zstd/fse.rs', 'zstd/literals.rs', 'zstd/sequences.rs'):
        (scratch / k).write_bytes(checked(src / CODE / k, expected[CODE / k]))
    subprocess.run(['patch', '-s', '-f', '--fuzz=0', '-p1', '-R'],
                   cwd=scratch, input=delta, check=True)
    log = subprocess.check_output(
        [sys.executable, '-B', str(RAW / 'verify.py'), '--proposal', str(out)],
        cwd=ROOT)
    if log != (RAW / 'offline.log').read_bytes():
        raise ValueError('raw dictionary comparison changed')
    print('Restored four raw-dictionary inputs and replayed rawdict44 and modern43')


def grid(tag, file, kind, want):
    rows = (HERE.parent / ('RE-009-i3910-' + tag) / file).read_text(encoding="utf-8").splitlines()
    pairs = Counter((int(x[1]), int(x[2])) for x in map(str.split, rows) if x[0] == kind)
    if pairs != Counter((v, t) for v in range(6) for t in want):
        raise ValueError(f'fixture coverage {tag} {file}')
    return sum(pairs.values())


def verify(src, raw):
    checked(ROOT / 'artifacts/node/115/hl-node', TARGET)
    expected = pins()
    for k, h in expected.items():
        checked(src / k, h)
    print('Node', TARGET, 'checked inputs', len(expected))
    n = sum(grid(tag, 'expected.txt', 'sst', tags) for tag, tags in
            [('zlib43', [2]), ('bzip43', [3]), ('blocks41', [4, 5]), ('zstd43', [7, 64])])
    m = grid('dicttable44', 'fixtures.txt', 'sst', [4, 5, 7, 64] * 2)
    t = sum(grid('zdtrained44', file, 'sst', [7, 64]) for file in ('fixtures.txt', 'trained.txt'))
    print('Checked grids', n, 'isolated frames,', m, 'plain or raw history,', t, 'trained tables')
    for name, counts in [('focus', (2, 10)), ('full', (56, 223))]:
        text = (HERE / (name + '.log')).read_text(encoding="utf-8")
        results = re.findall(r'^test result: ok\. (\d+) passed; 0 failed; 0 ignored;', text, re.M)
        if 'test result: FAILED' in text or (len(results), sum(map(int, results))) != counts:
            raise ValueError(f'incomplete Linux receipt {name}')
        print('Linux receipt', name, *counts)
    raw_snapshot(src, raw, expected)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', type=Path, default=ROOT)
    parser.add_argument('--raw', type=Path, help='keep the restored rawdict44 inputs in this fresh directory')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        verify(args.source.resolve(), args.raw.resolve() if args.raw else Path(temp) / 'raw')
