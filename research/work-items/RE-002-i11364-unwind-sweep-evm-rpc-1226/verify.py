"""RE-002 #11364 / #3922: unwind records of evm-rpc windows that had no unwind result.

  verify.py                 recheck results.tsv and records.jsonl against #115 (no compiler), then the controls
  verify.py --objects DIR   bind the functions of the objects in DIR/<build key>/*.o and rewrite the ledger

A compiled function counts for a window only if it has the length of the window and equals #115 outside its
relocation fields. #115 is read as data; nothing built is run.
"""
import argparse
import csv
import importlib.util
import io
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402
import unwind_compare_115 as unwind  # noqa: E402

spec = importlib.util.spec_from_file_location('unwind_comparison_compare', ROOT / 'research/work-items/RE-002-node115-unwind-comparison/compare.py')
compare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compare)
COLUMNS = 'start packet prior result record seen literal build symbol'.split()
HEXED = ('cfa', 'cie', 'lsda')


def enc(frame):
    return {f: frame[f].hex() if f in HEXED and frame[f] is not None else list(frame[f]) if f == 'types' and frame[f] is not None else frame[f]
            for f in unwind.FIELDS}


def dec(record):
    return {f: bytes.fromhex(record[f]) if f in HEXED and record[f] is not None else tuple(record[f]) if f == 'types' and record[f] is not None else record[f]
            for f in unwind.FIELDS}


def registry():
    rows = [w for w in byte_progress.load_registry(ROOT)['windows'] if w.get('target', 'node115') == 'node115']
    assert len({w['start'] for w in rows}) == len(rows), 'duplicate registry start'
    return {w['start']: w for w in rows}


def read():
    rows = list(csv.DictReader(io.StringIO((HERE / 'results.tsv').read_text()), delimiter='\t'))
    return rows, [json.loads(line) for line in (HERE / 'records.jsonl').read_text().splitlines()]


def bind(target, folder):
    """Best compiled function for each window of wanted.txt: an equal record goes before a padded one."""
    wanted = {}
    for start in (int(x, 16) for x in (HERE / 'wanted.txt').read_text().split()):
        wanted.setdefault(target.fdes[start]['end'] - start, []).append(start)
    best = {}
    for path in sorted(Path(folder).glob('*/*.o')):
        data = path.read_bytes()
        if data[:4] != b'\x7fELF' or data[16:20] != b'\x01\0\x3e\0':
            continue
        obj = unwind.Object(data)
        for names, section, offset, size in obj.functions():
            for start in wanted.get(size, ()):
                body, fields = obj.body(section, offset, size)
                code = target.body(start, size)
                if not (unwind.same_code(body, fields, code) and obj.relaxed(section, offset, body, code)):
                    continue
                frame = obj.frame(section, offset)
                result = unwind.cause(frame, target.frame(start))
                rank = ('equal', 'padding').index(result) if result in ('equal', 'padding') else 2
                if start not in best or rank < best[start][0]:
                    best[start] = rank, result, names[0], path.parent.name, size - sum(w for _, w in fields), frame
    known, rows, records = registry(), [], []
    for start, (_, result, symbol, key, literal, frame) in sorted(best.items()):
        w = known[start]
        while w.get('prior_candidate'):
            w = w['prior_candidate']
        owner = w['source']['path'].split('/')[2]
        ident = compare.digest(frame)
        rows.append(dict(zip(COLUMNS, (f'{start:x}', owner, '-', result, ident, '1', str(literal), key, symbol))))
        records.append(dict(start=f'{start:x}', result=result, record=ident, compiled=enc(frame)))
    out = io.StringIO()
    writer = csv.DictWriter(out, COLUMNS, delimiter='\t', lineterminator='\n')
    writer.writeheader()
    writer.writerows(rows)
    (HERE / 'results.tsv').write_text(out.getvalue())
    (HERE / 'records.jsonl').write_text(''.join(json.dumps(r, sort_keys=True) + '\n' for r in records))
    (HERE / 'summary.json').write_text(json.dumps(totals(target, rows), indent=1, sort_keys=True) + '\n')


def totals(target, rows):
    out = {}
    for row in rows:
        fde, lsda = compare.record_bytes(target, int(row['start'], 16))
        t = out.setdefault(row['result'], dict(windows=0, fde_bytes=0, lsda_bytes=0))
        t['windows'] += 1
        t['fde_bytes'] += fde
        t['lsda_bytes'] += lsda
    return out


def check(target, rows, records, known):
    need = unwind.require
    need([r['start'] for r in rows] == [r['start'] for r in records], 'the two tables name the same windows in the same order')
    starts = [int(r['start'], 16) for r in rows]
    need(starts == sorted(set(starts)), 'ascending, no duplicate')
    wanted = {int(x, 16) for x in (HERE / 'wanted.txt').read_text().split()}
    need(set(starts) <= wanted, 'only windows of wanted.txt')
    keys = {line.split('\t')[0] for line in (HERE / 'builds.tsv').read_text().splitlines()[1:]}
    for start, row, record in zip(starts, rows, records):
        need(start in known and known[start]['end'] == target.fdes[start]['end'], f'{start:x}: one whole registered FDE')
        need(row['build'] in keys, f'{start:x}: build')
        compiled, frame = dec(record['compiled']), target.frame(start)
        need(compare.digest(compiled) == row['record'] == record['record'], f'{start:x}: digest')
        need(unwind.cause(compiled, frame) == row['result'] == record['result'], f'{start:x}: verdict')
        need(row['result'] in ('equal', 'padding'), f'{start:x}: open verdict')
        need((compare.digest(frame) == row['record']) == (row['result'] == 'equal'), f'{start:x}: digest of the target')
    found = totals(target, rows)
    need(found == json.loads((HERE / 'summary.json').read_text()), 'totals')
    return found


def controls(target, rows, records, known):
    def copy():
        return json.loads(json.dumps(rows)), json.loads(json.dumps(records))

    def flip(field, at):
        r, k = copy()
        x = next(x for x in k if x['compiled'][field])
        raw = bytearray.fromhex(x['compiled'][field])
        raw[at] ^= 1
        x['compiled'][field] = raw.hex()
        return r, k

    def edit(change):
        r, k = copy()
        change(r, k)
        return r, k

    cases = [('digest altered', edit(lambda r, k: r[0].update(record='0' * 16))),
             ('call frame byte flipped', flip('cfa', 1)),
             ('call-site table byte flipped', flip('lsda', -1)),
             ('range one byte longer', edit(lambda r, k: k[2]['compiled'].update(range=k[2]['compiled']['range'] + 1))),
             ('verdict relabelled', edit(lambda r, k: r[0].update(result='padding' if r[0]['result'] == 'equal' else 'equal'))),
             ('row moved by 16 bytes', edit(lambda r, k: [x[0].update(start=f"{int(x[0]['start'], 16) + 16:x}") for x in (r, k)])),
             ('last window dropped', (rows[:-1], records[:-1])),
             ('duplicate row', (rows + rows[:1], records + records[:1]))]
    out = []
    for name, (r, k) in cases:
        try:
            check(target, r, k, known)
            out.append((name, 'ACCEPTED'))
        except (ValueError, KeyError):
            out.append((name, 'rejected'))
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--objects')
    folder = parser.parse_args().objects
    target = unwind.load_target()
    if folder:
        bind(target, folder)
    rows, records = read()
    known = registry()
    print('ok    %d windows: %s' % (len(rows), json.dumps(check(target, rows, records, known), sort_keys=True)))
    missing = sorted({int(x, 16) for x in (HERE / 'wanted.txt').read_text().split()} - {int(r['start'], 16) for r in rows})
    print('open  ' + (' '.join(hex(x) for x in missing) or 'none'))
    for name, outcome in controls(target, rows, records, known):
        print(f'control {name}: {outcome}')
        unwind.require(outcome == 'rejected', name)


if __name__ == '__main__':
    main()
