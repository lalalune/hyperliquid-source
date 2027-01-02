#!/usr/bin/env python3
"""Unwind records of functions of the vote-global executors against node #115, in every part.

  --check          compiled.json against #115: code outside relocation fields, whole unwind record, results.tsv
  --self-test      corrupted inputs must be refused
  --objects OUT    the objects of build.py OUT must give the bodies and unwind records of compiled.json
  --write OUT      write compiled.json and results.tsv from such objects

#115 is parsed as data and never run. extract.py and placing.py are those of the bridge-rest sweep; the rest of this
script follows the bridge-last-records sweep.
"""
import copy
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'research/byte-windows.json').is_file())
sys.path.insert(0, str(ROOT / 'research/work-items/RE-002-i11364-unwind-sweep-bridge-rest'))
import extract  # noqa: E402
import placing  # noqa: E402

need = placing.need
REL = 'research/work-items/' + HERE.name
HEAD = ('start', 'packet', 'prior', 'result', 'record', 'seen', 'literal', 'build', 'symbol')


def steps():
    rows = [line.split('\t') for line in (HERE / 'steps.tsv').read_text().splitlines()[1:] if line]
    out = {int(a, 16): (packet, case) for a, packet, case in rows}
    if len(out) != len(rows):
        raise ValueError('duplicate start address in steps.tsv')
    return out


def load():
    return placing.Node(ROOT / 'artifacts/node/115/hl-node'), extract.uc.Image((ROOT / extract.uc.TARGET).read_bytes(), extract.uc.TARGET_NAMES)


def result(compiled, node, image):
    known, rows = steps(), []
    need(sorted(known) == sorted(int(r['start'], 16) for r in compiled), 'functions and steps.tsv differ')
    for r in compiled:
        a = int(r['start'], 16)
        need(image.fdes[a]['end'] - a == r['size'], r['start'] + ': extent')
        _, _, outside, equal = placing.place(node, {**r, 'start': a})
        need(not outside and equal, r['start'] + ': code differs')
        verdict = extract.verdict(r, image.frame(a))  # equal, or padding: other DW_CFA_nop bytes at the end and nothing else
        rows.append((r['start'][2:], known[a][0], '-', verdict, r['record'], '1', str(r['size']), REL + '#' + known[a][1], r['symbol']))
    return '\n'.join('\t'.join(r) for r in [HEAD] + rows) + '\n'


def check(compiled, given):
    need((HERE / 'results.tsv').read_text() == result(compiled, *given), 'results.tsv differs')
    return len(compiled)


def self_test(compiled, given):
    n = 0
    for i, r in enumerate(compiled):
        fields = {p for off, kind, *_ in r['relocations'] for p in range(off, off + placing.WIDTH[kind])}
        free = next(p for p in range(r['size'] // 2, r['size']) if p not in fields)
        body = bytearray.fromhex(r['body'])
        body[free] ^= 1
        for change in ({'body': body.hex()}, {'record': r['record'][::-1]}, {'unwind': ['personality']}, {'unwind': ['types']}, {'unwind': ['cfa'], 'cfa': '00'}):
            bad = copy.deepcopy(compiled)
            bad[i].update(change)
            try:
                check(bad, given)
            except (ValueError, KeyError):
                n += 1
                continue
            raise SystemExit('accepted a corrupted input: %s %s' % (r['start'], list(change)))
    try:
        check(compiled[1:], given)
        raise SystemExit('accepted a missing function')
    except ValueError:
        n += 1
    print('self-test: %d corrupted inputs refused' % n)


def built(folder):
    """The compiled function for each address, taken only from the case that steps.tsv names."""
    return [r for a, (packet, case) in sorted(steps().items())
            for r in extract.functions(list(extract.files(Path(folder) / packet.replace('RE-010-node115-', '') / case)), [a])]


def main(argv):
    path, mode = HERE / 'compiled.json', argv[0] if argv else ''
    if mode == '--check':
        print('check: %d unwind records as in results.tsv' % check(json.loads(path.read_text()), load()))
    elif mode == '--self-test':
        self_test(json.loads(path.read_text()), load())
    elif mode == '--write' and len(argv) == 2:
        got = built(argv[1])
        text = result(got, *load())
        path.write_text(json.dumps(got, indent=1) + '\n')
        (HERE / 'results.tsv').write_text(text)
        print('wrote %d' % len(got))
    elif mode == '--objects' and len(argv) == 2:
        got, want = built(argv[1]), json.loads(path.read_text())
        key = lambda rows: [(r['start'], r['body'], r['unwind'], r['record'], [x[:2] + x[3:4] for x in r['relocations']]) for r in rows]  # noqa: E731
        need(key(got) == key(want), 'the build differs from compiled.json')
        print('objects: %d functions, all as in compiled.json' % len(got))
    else:
        raise SystemExit(__doc__)


if __name__ == '__main__':
    main(sys.argv[1:])
