"""Unwind records of the risk code windows of node #115 that have no registered .eh_frame record (issue #3916). MIT.
  unwind.py OBJDIR [OBJDIR ...]   compare and print one row per window
  unwind.py --write OBJDIR ...    also write results.tsv and records.json (the chosen compiled record of each window)
  unwind.py --check               no compiler or objects: re-compare records.json with node #115 and require
                                  results.tsv (and the control) to follow
Adapted from RE-005-node115-serialization-unwind-records/unwind.py; only the scope differs. The scope is the
first-party rows of RE-007-node115-risk-function-inventory/unwind_gap.tsv. Each OBJDIR holds relocatable ELF
objects captured by hook.py from a packet's own rebuild (collect.py, packets.txt). Every compiled function of
the same size whose code equals the #115 body outside relocation fields (tools/unwind_compare_115.py same_code
and relaxed) is a candidate. Its .eh_frame FDE, CIE, personality and .gcc_except_table entry are compared with
the #115 record by unwind_compare_115's differences() and cause(). A window is 'equal' if any candidate's record
is equal, else 'padding' if any candidate differs only by end-of-object padding, otherwise it takes the result
of the first candidate; 'no-candidate' when no captured function has its code.
Control: flipping one bit of the #115 call frame program of the first equal window must be detected.
The captured binary is parsed, never executed.
"""
import csv
import hashlib
import json
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as uc  # noqa: E402

INVENTORY = ROOT / 'research/work-items/RE-007-node115-risk-function-inventory/unwind_gap.tsv'
RANK = ['equal', 'padding']
FIELDS = ('range', 'cfa', 'cie', 'personality', 'lsda', 'types', 'sites')
BYTES = ('cfa', 'cie', 'lsda')


def codecs():
    rows = csv.DictReader(INVENTORY.open(), delimiter='\t')
    return sorted((int(r['start'], 16), int(r['start'], 16) + int(r['bytes'])) for r in rows if r['kind'] == 'first-party')


def objects(dirs):
    seen = set()
    for d in dirs:
        for p in sorted(Path(d).glob('*.o')):
            data = p.read_bytes()
            h = hashlib.sha256(data).hexdigest()
            if h in seen:
                continue
            seen.add(h)
            yield Path(d).name, h[:16], uc.Object(data)


def encode(rec):
    out = dict()
    for k in FIELDS:
        v = rec[k]
        if isinstance(v, bytes):
            v = v.hex()
        elif k == 'sites' and v is not None:
            v = [list(x) for x in v]
        elif isinstance(v, tuple):
            v = list(v)
        out[k] = v
    return out


def decode(rec):
    out = dict()
    for k in FIELDS:
        v = rec[k]
        if v is not None and k in BYTES:
            v = bytes.fromhex(v)
        elif v is not None and k == 'sites':
            v = [tuple(x) for x in v]
        elif v is not None and k == 'types':
            v = tuple(v)
        out[k] = v
    return out


def judge(have, frame):
    if not have:
        return 'no-record'
    return 'equal' if not uc.differences(have, frame) else uc.cause(have, frame)


def control(have, frame):
    frame = dict(frame)
    frame['cfa'] = bytes([frame['cfa'][0] ^ 1]) + frame['cfa'][1:]
    return bool(uc.differences(have, frame))


def tally(results):
    counts = dict()
    for r in results:
        counts[r] = counts.get(r, 0) + 1
    return ' '.join('%s=%d' % kv for kv in sorted(counts.items()))


def check():
    target = uc.load_target()
    records = json.loads((PACKET / 'records.json').read_text())
    rows = list(csv.DictReader((PACKET / 'results.tsv').open(), delimiter='\t'))
    want = [hex(a) for a, _ in codecs()]
    bad = int([r['start'] for r in rows] != want)
    for r in rows:
        rec = records.get(r['start'])
        got = 'no-candidate' if rec is None else judge(decode(rec), target.frame(int(r['start'], 16)))
        bad += got != r['result']
    first = min(int(r['start'], 16) for r in rows if r['result'] == 'equal')
    caught = control(decode(records[hex(first)]), target.frame(first))
    print('check: %d windows, %d records, %d disagreements; %s' % (len(rows), len(records), bad,
                                                                 tally(r['result'] for r in rows)))
    print('control: one-bit change to the #115 call frame program of %s is %s'
          % (hex(first), 'detected' if caught else 'MISSED'))
    sys.exit(1 if bad or not caught else 0)


def main(argv):
    if '--check' in argv:
        return check()
    write = '--write' in argv
    dirs = [a for a in argv if not a.startswith('--')]
    target = uc.load_target()
    want = dict()
    for a, e in codecs():
        if a in target.fdes:
            f = target.frame(a)
            want[a] = (f, target.body(a, f['range']))
    best = dict()
    for group, h, obj in objects(dirs):
        for names, shndx, offset, size in obj.functions():
            for a, (frame, code) in want.items():
                if frame['range'] != size:
                    continue
                body, fields = obj.body(shndx, offset, size)
                if not (uc.same_code(body, fields, code) and obj.relaxed(shndx, offset, body, code)):
                    continue
                have = obj.frame(shndx, offset)
                row = (judge(have, frame), group, h, names[0], have)
                old = best.get(a)
                if old is None or (row[0] in RANK and (old[0] not in RANK or RANK.index(row[0]) < RANK.index(old[0]))):
                    best[a] = row
    out = []
    for a, e in codecs():
        r = best.get(a, ('no-candidate', '', '', '', None))
        out.append([hex(a), e - a] + list(r[:4]))
    for r in out:
        print('\t'.join(str(x) for x in r))
    print('summary', tally(r[2] for r in out))
    first = min(a for a, r in best.items() if r[0] == 'equal')
    caught = control(best[first][4], want[first][0])
    print('control: one-bit change to the #115 call frame program of %s is %s'
          % (hex(first), 'detected' if caught else 'MISSED'))
    if not caught:
        sys.exit(1)
    if write:
        with (PACKET / 'results.tsv').open('w', newline='') as fh:
            w = csv.writer(fh, delimiter='\t', lineterminator='\n')
            w.writerow(['start', 'bytes', 'result', 'harness', 'object', 'symbol'])
            w.writerows(out)
        records = dict((hex(a), encode(r[4])) for a, r in sorted(best.items()) if r[4])
        (PACKET / 'records.json').write_text(json.dumps(records, indent=0, sort_keys=True) + '\n')


if __name__ == '__main__':
    main(sys.argv[1:])
