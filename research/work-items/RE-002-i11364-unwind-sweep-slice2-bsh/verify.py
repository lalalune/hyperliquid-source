#!/usr/bin/env python3
"""RE-002 #11364: unwind records of registered #115 windows that no other ledger covers, Slice 2 standalone/Cargo/build.sh sweep.

  verify.py                        recheck results.tsv against #115 and run the controls (no compiler)
  verify.py --report LEDGER...     merge the ledgers that sweep.py wrote and rewrite the result files

A window is bound to a compiled function when the complete code is equal outside that function's own
relocation fields (compare.py of RE-002-node115-unwind-comparison). The node is parsed, never executed.
"""
import argparse
from collections import Counter, defaultdict
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_registry as registry  # noqa: E402

spec = importlib.util.spec_from_file_location(
    'unwind_sweep_w1', HERE.parent / 'RE-002-i11364-unwind-sweep-w1/verify.py')
w1 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(w1)
compare, unwind = w1.compare, w1.unwind
ROW = ('start', 'packet', 'prior', 'result', 'record', 'seen', 'literal', 'build', 'symbol')
RANK = registry.RANK
MINE = f'research/work-items/{HERE.name}/results.tsv'


def others(target):
    """Best verdict of every other committed ledger: start -> verdict."""
    return {va: rec['result'] for va, rec in registry.import_ledgers(target, ROOT, exclude=(MINE,)).items()}


# Component packets that already have a verdict but that tools/unwind_registry.py does not import:
# file -> (start column, (verdict column, value) or None when every listed window is equal).
COMPONENT = {
    'RE-010-node115-action-dispatch-unwind-ledger/ledger.tsv': ('start', ('status', 'equal')),
    'RE-008-node115-consensus-unwind-join/supplement.tsv': ('start', ('unwind', 'equal')),
    'RE-004-node115-fees-unwind/results.tsv': ('start', ('result', 'equal')),
    'RE-007-i3916-risk-unwind-records/results.tsv': ('start', ('result', 'equal')),
    'RE-005-i3907-codec-unwind-replay/scope.tsv': ('start', None),
    'RE-011-i3918-evm-unwind-data-windows/records.tsv': ('function', ('section', '.eh_frame')),
    'RE-011-i3922-evm-rpc-unwind-data-windows/records.tsv': ('function', ('section', '.eh_frame')),
    'RE-002-i11364-elf-layout-data-w3-unwind-rebuilds/records.tsv': ('function', ('section', '.eh_frame')),
    'RE-002-i11364-elf-layout-data-w4-workspace-unwinds/records.tsv': ('function', ('section', '.eh_frame')),
    'RE-007-i3920-dex-registry-unwind-data-windows/records.tsv': ('function', ('section', '.eh_frame')),
    'RE-011-i3917-bridge-unwind-objects/records.json': ('start', None),
    'RE-001-i3914-l1-shared-unwind-objects/records.json': ('start', None),
    'RE-001-i3914-l1-shared-unwind-rebuilt/records.json': ('start', None),
}


def component_equal():
    """Windows whose whole record a component packet has already found equal: start -> packet file."""
    out = {}
    for name, (column, want) in COMPONENT.items():
        text = (HERE.parent / name).read_text()
        if name.endswith('.json'):
            found = [r['start'] for r in json.loads(text)['records']
                     if len(r['equal']) == 3 and all(v is True for v in r['equal'].values())]
        else:
            head, *lines = [line.split('\t') for line in text.splitlines() if not line.startswith('#')]
            table = [dict(zip(head, line)) for line in lines]
            found = [r[column] for r in table if want is None or r[want[0]] == want[1]]
        unwind.require(bool(found), f'{name}: no equal window read')
        for start in found:
            out.setdefault(int(start, 16), name)
    return out


def tally(target, rows):
    assert len({r['start'] for r in rows}) == len(rows), 'duplicate tally row'
    out = defaultdict(Counter)
    for r in rows:
        fde, lsda = compare.record_bytes(target, int(r['start'], 16))
        out[f"{'open' if r['prior'] == '-' else 'improved'}.{r['result']}"].update(
            windows=1, fde_bytes=fde, lsda_bytes=lsda, under_8_literal_bytes=int(int(r['literal']) < compare.WEAK))
    return {k: dict(v) for k, v in sorted(out.items())}


def report(target, paths):
    ledger, notes = compare.Ledger(target, ROOT / 'work/unwind-sweep-slice2-bsh/none.pickle'), {}
    for path in map(Path, paths):
        ledger.merge(path)
        log = path.with_suffix('.disagreements')
        for line in log.read_text().splitlines() if log.exists() else ():
            row = json.loads(line)
            notes[row['start'], row['record']] = row
    prior, owners, component, dropped = others(target), w1.window_owners(), component_equal(), Counter()
    names, rows, records = [h['name'] for h in ledger.harnesses], [], []
    for start, seen in sorted(ledger.rows.items()):
        if start not in ledger.windows:
            continue
        result = min((v[0] for v in seen.values()), key=lambda v: RANK.get(v, len(RANK)))
        before = prior.get(start, '-')
        if before != '-' and RANK.get(result, 9) >= RANK[before]:
            continue
        if start in component:
            dropped[component[start].split('/')[0]] += 1
            continue
        ident, (_, harness, symbol, literal) = next((k, v) for k, v in seen.items() if v[0] == result)
        rows.append(dict(zip(ROW, (f'{start:x}', owners.get(start, '-'), before, result, ident, str(len(seen)),
                                   str(literal), names[harness], symbol))))
        if result != 'equal':
            records.append({k: v for k, v in notes[f'{start:x}', ident].items() if k != 'sites'})
    (HERE / 'results.tsv').write_text('\n'.join(['\t'.join(ROW), *('\t'.join(r.values()) for r in rows)]) + '\n')
    (HERE / 'records.jsonl').write_text(''.join(json.dumps(r, sort_keys=True) + '\n' for r in records))
    keys = ('name', 'functions', 'bound', 'note')
    used = Counter(r['build'] for r in rows)
    (HERE / 'harnesses.tsv').write_text('\t'.join((*keys, 'windows_here')) + '\n' + ''.join(
        '\t'.join(' '.join(str(h[k]).split()) for k in keys) + f"\t{used[h['name']]}\n"
        for h in sorted(ledger.harnesses, key=lambda h: h['name'])))
    left = Counter(owners.get(s, '-') for s in ledger.windows if s not in prior and s not in ledger.rows and
                   s not in component)
    out = dict(target_sha256=unwind.SHA256, rustc='1.95.0 (59807616e 2026-04-14)', compared_windows=len(ledger.windows),
               builds=len(names), builds_with_functions=sum(h['functions'] > 0 for h in ledger.harnesses),
               totals=tally(target, rows), left_to_component_packets=dict(dropped.most_common()), without_result=dict(
                   windows=sum(left.values()), packets=len(left), largest=dict(left.most_common(25))))
    (HERE / 'summary.json').write_text(json.dumps(out, indent=1) + '\n')


def load():
    rows = [dict(zip(ROW, line.split('\t'))) for line in (HERE / 'results.tsv').read_text().splitlines()[1:]]
    return rows, [json.loads(line) for line in (HERE / 'records.jsonl').read_text().splitlines()]


def check(target, rows, records, known):
    """Every verdict that can be decided without a compiler. Returns windows another ledger has gained since."""
    saved = json.loads((HERE / 'summary.json').read_text())
    kept, seen, later = {r['start']: r for r in records}, set(), 0
    for r in rows:
        start, va = r['start'], int(r['start'], 16)
        unwind.require(va not in seen and va in target.fdes, f'{start}: duplicate row or no FDE')
        seen.add(va)
        frame = target.frame(va)
        unwind.require((compare.digest(frame) == r['record']) == (r['result'] == 'equal'), f'{start}: verdict')
        now = known.get(va, '-')
        gained = now != r['prior'] and now != '-' and (r['prior'] == '-' or RANK[now] < RANK[r['prior']])
        unwind.require(now == r['prior'] or gained, f'{start}: prior verdict')
        later += gained
        if r['result'] == 'equal':
            continue
        # The verdict has to follow from the compiled program and table that are kept here.
        mine = kept[start]
        unwind.require(mine['record'] == r['record'], f'{start}: compiled record')
        table = bytes.fromhex(mine['lsda'])
        parsed = unwind.parse_lsda(table, 0, len(table), lambda field, raw: None) if table else {}
        built = dict(frame, cfa=bytes.fromhex(mine['cfa']), lsda=table or None, sites=parsed.get('sites'))
        unwind.require(unwind.cause(built, frame) == r['result'], f'{start}: verdict from the kept bytes')
    unwind.require(tally(target, rows) == saved['totals'], 'totals')
    return later


def controls(target, rows, records, known):
    equal = next(i for i, r in enumerate(rows) if r['result'] == 'equal' and r['prior'] == '-' and
                 int(r['start'], 16) not in known)
    padded = next((r['start'] for r in rows if r['result'] == 'padding'), None)
    digest = rows[equal]['record']

    def edit(**change):
        return [dict(r, **change) if i == equal else r for i, r in enumerate(rows)]
    cases = [('equal record digest altered', edit(record=('1' if digest[0] == '0' else '0') + digest[1:]), records),
             ('equal window relabelled padding', edit(result='padding'), records),
             ('prior verdict invented', edit(prior='call-site-ranges'), records),
             ('equal window dropped', rows[:equal] + rows[equal + 1:], records),
             ('duplicate row', [*rows, rows[equal]], records)]
    if padded is not None:
        flip = [dict(r, cfa=('00' if r['cfa'][:2] != '00' else '01') + r['cfa'][2:]) if r['start'] == padded else r
                for r in records]
        cases.append(('padding window claimed equal',
                      [dict(r, result='equal') if r['start'] == padded else r for r in rows], records))
        cases.append(('padding program changed', rows, flip))
    for name, case, kept in cases:
        try:
            check(target, case, kept, known)
        except ValueError:
            print(f'control: {name}: rejected')
        else:
            raise SystemExit(f'control accepted: {name}')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--report', nargs='+', metavar='LEDGER')
    args = ap.parse_args()
    target = unwind.load_target()
    if args.report:
        report(target, args.report)
    rows, records = load()
    known = others(target)
    later = check(target, rows, records, known)
    print(f'{len(rows)} windows rechecked against #115; {later} of them are in another ledger too by now')
    print(json.dumps(json.loads((HERE / 'summary.json').read_text())['totals'], indent=1))
    controls(target, rows, records, known)


if __name__ == '__main__':
    main()
