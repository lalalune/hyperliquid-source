#!/usr/bin/env python3
"""What packets recorded about the data operands of the owned functions. See README.md, "Content of the operands".

  operands.py --write    operands.tsv (one row per owned function) and operands.json, from the registry and the packets of this checkout
  operands.py --check    count again and compare

The judging is that of RE-001-node115-five-operand-audit, imported unchanged: an operand counts as equal only if a packet recorded what its own compiled
object holds there and #115 holds the same. Nothing is compiled here, and nothing read from #115 is taken as compiled content. New code, MIT.
"""
import collections, gzip, json, os, sys, tempfile
from pathlib import Path

import inventory as I

HERE, ROOT = I.HERE, I.ROOT
AUDIT = ROOT / 'research/work-items/RE-001-node115-five-operand-audit'
CLASSES = {'equal': 'equal', 'only a path or line difference': 'path_or_line', 'differs': 'differs', 'never compiled': 'never_compiled', 'not recorded in the evidence': 'not_recorded'}
COLUMNS = ['start', 'bytes', 'compare_state', 'registered_under', 'data_operands', *CLASSES.values()]


def owned():
    return {int(r['start'], 16): r for r in I.read('inventory.tsv') if I.counted(r)}


def registry_rows(starts):
    """The registry rows of the owned functions, with their earlier candidates."""
    sys.path.insert(0, str(ROOT / 'tools'))
    import byte_progress
    return [w for w in byte_progress.load_registry(ROOT)['windows'] if w['target'] == 'node115' and w['start'] in starts]


def judge(windows):
    """The audit of the five components, run on these windows only."""
    with tempfile.TemporaryDirectory() as tmp:
        cache = Path(tmp) / 'rows.json.gz'
        cache.write_bytes(gzip.compress(json.dumps([[{**w, 'component': I.ME, 'scope': 'owned'} for w in windows], []]).encode(), 1))
        os.environ['REG_CACHE'], os.environ['CAPS'] = str(cache), str(Path(tmp) / 'none')
        sys.path.insert(0, str(AUDIT))
        import audit, records
        # The packet that compiled the real keys after the audit was written: the key is the operand at +11.
        plain = records.sourced

        def sourced(rows):
            got, name = plain(rows), 'RE-001-node115-five-json-field-keys'
            keys = {int(r['start'], 16) if isinstance(r['start'], str) else r['start']: r['key'] for r in json.loads((AUDIT.parent / name / 'comparison.json').read_text(encoding="utf-8"))['records']}
            for w in rows:
                if w['start'] in keys and name in records.origin(w)[1]:
                    got[w['start']] = 11, ['bytes', keys[w['start']].encode().hex()], 'record: ' + name
            return got
        records.sourced = sourced
        return audit.run()[2]


def tables(windows=None):
    mine = owned()
    windows = windows or registry_rows(mine)
    assert {w['start'] for w in windows} == set(mine) and len(windows) == len(mine), 'one window for each owned function'
    by, found = collections.defaultdict(collections.Counter), judge(windows)
    for r in found:
        by[r['window']][CLASSES[r['cls']]] += 1
    rows = [[r['start'], r['bytes'], r['compare_state'], r['owner_on_main'], str(sum(by[a].values())), *(str(by[a][c]) for c in CLASSES.values())] for a, r in sorted(mine.items())]
    origins = collections.Counter(r['origin'] for r in found if CLASSES[r['cls']] == 'not_recorded')
    return rows, numbers([dict(zip(COLUMNS, r)) for r in rows]) | {'not_recorded_by_first_packet': dict(sorted(origins.items(), key=lambda x: (-x[1], x[0])))}


def numbers(rows):
    out = {}
    for state in ('raw-equal', 'relocation-qualified'):
        part = [r for r in rows if r['compare_state'] == state]
        out[state] = {'functions': len(part), 'data_operands': sum(int(r['data_operands']) for r in part),
                      **{c: {'operands': sum(int(r[c]) for r in part), 'functions': sum(r[c] != '0' for r in part)} for c in CLASSES.values()},
                      'functions_without_a_data_operand': sum(r['data_operands'] == '0' for r in part),
                      'functions_with_every_data_operand_equal': sum(r['data_operands'] == r['equal'] != '0' for r in part)}
    return out


def main(windows=None):
    rows, total = tables(windows)
    table, summary = I.text(COLUMNS, rows), json.dumps(total, indent=1) + '\n'
    if '--write' in sys.argv:
        (HERE / 'operands.tsv').write_text(table, encoding="utf-8")
        (HERE / 'operands.json').write_text(summary, encoding="utf-8")
    elif (HERE / 'operands.tsv').read_text(encoding="utf-8") != table or (HERE / 'operands.json').read_text(encoding="utf-8") != summary:
        raise SystemExit('FAIL  operands.tsv or operands.json is not what the registry and the packets of this checkout give')
    print('ok    %d data operands of %d owned functions' % (sum(int(r[4]) for r in rows), len(rows)))
    print(json.dumps(numbers([dict(zip(COLUMNS, r)) for r in rows]), indent=1))


if __name__ == '__main__':
    if sys.argv[1:] not in (['--write'], ['--check']):
        raise SystemExit(__doc__)
    main()
