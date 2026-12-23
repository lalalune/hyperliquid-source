#!/usr/bin/env python3
"""Where the compiled FDE of each 'padding' codec sits in its harness object (RE-005, #3929).

  position.py OBJDIR [OBJDIR ...]           print one row per padding codec from captured objects (collect.py)
  position.py --write OBJDIR [OBJDIR ...]   also write positions.tsv
  position.py --check                       no objects: require positions.tsv to name every padding row of
                                            results.tsv with its object and symbol, each FDE last in its object

For each codec that results.tsv calls 'padding' it opens the object named by results.tsv (first 16 hex digits of
its SHA-256) and finds the FDE of the function named by results.tsv. It reports that FDE's index and the number of
FDEs in the object's .eh_frame, and how many FDEs of that object carry the four extra DW_CFA_nop bytes
(unwind_compare_115.trimmed). lastfde.py shows that rustc 1.95 adds them only to the last FDE of an object.
No binary is executed.
"""
import csv
import hashlib
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as uc  # noqa: E402

HEAD = ['start', 'bytes', 'object', 'symbol', 'fde_index', 'fdes_in_object', 'padded_fdes_in_object', 'last']


def padding_rows():
    return [r for r in csv.DictReader((PACKET / 'results.tsv').open(), delimiter='\t') if r['result'] == 'padding']


def found(dirs):
    out = dict()
    for d in dirs:
        for p in sorted(Path(d).glob('*.o')):
            data = p.read_bytes()
            out.setdefault(hashlib.sha256(data).hexdigest()[:16], data)
    return out


def rows(dirs):
    objs, out = found(dirs), []
    for r in padding_rows():
        if r['object'] not in objs:
            raise SystemExit('object %s of %s not captured' % (r['object'], r['start']))
        obj = uc.Object(objs[r['object']])
        places = list(obj.frame_places())
        where = [(s, o) for names, s, o, size in obj.functions() if r['symbol'] in names]
        if len(where) != 1 or where[0] not in places:
            raise SystemExit('%s: symbol %s has %d places with an FDE' % (r['start'], r['symbol'], len(where)))
        padded = sum(uc.trimmed(c) != c for c in (obj.frame(*p)['cfa'] for p in places))
        i = places.index(where[0])
        out.append(dict(start=r['start'], bytes=r['bytes'], object=r['object'], symbol=r['symbol'],
                        fde_index=i, fdes_in_object=len(places), padded_fdes_in_object=padded,
                        last=int(i == len(places) - 1)))
    return [dict((k, str(v)) for k, v in x.items()) for x in out]


def summary(got):
    last = sum(r['last'] == '1' for r in got)
    one = sum(r['padded_fdes_in_object'] == '1' for r in got)
    print('padding rows: %d; compiled FDE last in its object: %d; objects with exactly one padded FDE: %d; '
          'distinct objects: %d' % (len(got), last, one, len(set(r['object'] for r in got))))
    return last == len(got) and one == len(got)


def main(argv):
    path = PACKET / 'positions.tsv'
    if '--check' in argv:
        got = list(csv.DictReader(path.open(), delimiter='\t'))
        want = [(r['start'], r['object'], r['symbol']) for r in padding_rows()]
        same = [(r['start'], r['object'], r['symbol']) for r in got] == want
        ok = summary(got) and same
        print('positions.tsv against results.tsv: %s' % ('agrees' if ok else 'DISAGREES'))
        return 0 if ok else 1
    got = rows([a for a in argv if not a.startswith('--')])
    for r in got:
        print('\t'.join(r[k] for k in HEAD))
    ok = summary(got)
    if '--write' in argv:
        with path.open('w', newline='') as f:
            w = csv.DictWriter(f, HEAD, delimiter='\t', lineterminator='\n')
            w.writeheader()
            w.writerows(got)
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
