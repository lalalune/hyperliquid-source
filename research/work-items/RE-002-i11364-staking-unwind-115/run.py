"""RE-002 #11364 / #3928: unwind records of staking inventory functions that the bulk comparison has no row for.

  run.py --plan             list the harness crates and single-file probes of the packets behind those windows
  run.py --build            compile them into a private ledger (work/staking-unwind/ledger.pickle)
  run.py --report           write results.tsv and summary.json for the staking inventory
                            (a row an earlier pass bound here keeps its committed binding when the current,
                            uncommitted ledger has none or only a worse one; --check re-verifies it against the node record)
  run.py --check            recompute the report from the committed results and inputs (no compiler)

The ledger, binding rule and record comparison are those of RE-002-node115-unwind-comparison/compare.py
(code equal outside relocation fields over one complete FDE; FDE, CIE, personality and LSDA compared by
tools/unwind_compare_115.py). The node is parsed, never executed; compiled objects are read, never linked or run.
"""
import argparse
import csv
import json
import os
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
W = ROOT / 'research/work-items'
sys.path.insert(0, str(W / 'RE-002-node115-unwind-comparison'))
import compare  # noqa: E402

compare.WORK = ROOT / 'work/staking-unwind'
INVENTORY = W / 'RE-008-i3928-staking-function-inventory-115/inventory.tsv'
BULK = W / 'RE-002-node115-unwind-comparison/results.tsv'
VARIANTS = W / 'RE-002-i11364-build-variants/results.tsv'
OPEN = W / 'RE-002-node115-unwind-comparison/open.tsv'
COUNTED = {'A', 'B', 'C', 'M', 'P', 'T'}
HARNESS_ELSEWHERE = {'RE-002-i3929-p12-trading-state-rematch': 'RE-002-node115-trading-state-encoders/harness'}
COPIES = W / 'RE-001-node115-exact-copy-registration'


def tsv(path):
    with open(path, newline='') as f:
        return list(csv.DictReader(f, delimiter='\t'))


def inventory():
    return [r for r in tsv(INVENTORY) if r['set'] in COUNTED]


def prior():
    bulk, variants, open_ = {}, {}, {}
    for r in tsv(BULK):
        bulk.setdefault(int(r['start'], 16), set()).add(r['result'])
    for r in tsv(VARIANTS):
        variants.setdefault(int(r['start'], 16), set()).add(r['result'])
    for r in tsv(OPEN):
        for s in r['starts'].split():
            open_.setdefault(int(s, 16), set()).add(r['reason'])
    return bulk, variants, open_


def registry():
    out = {}
    for path in sorted((ROOT / 'research/byte-windows').glob('*.json')):
        data = json.loads(path.read_text())
        rows = data.get('windows', []) if isinstance(data, dict) else data
        for w in rows:
            if isinstance(w, dict) and 'start' in w and str(w.get('evidence', '')).startswith('research/work-items/'):
                s = w['start']
                s = int(s, 16) if isinstance(s, str) else s
                out.setdefault(s, set()).add(w['evidence'].split('/')[2])
    return out


def gaps():
    bulk, variants, open_ = prior()
    reg = registry()
    out = {}
    for r in inventory():
        s = int(r['start_va'], 16)
        if s in bulk or s in variants:
            continue
        for p in reg.get(s, ()):
            out.setdefault(p, set()).add(s)
    return out


def plan():
    crates, files = [], []
    for packet in sorted(gaps()):
        base = W / HARNESS_ELSEWHERE.get(packet, packet)
        tops = sorted(p.parent for p in base.rglob('Cargo.toml') if 'target' not in p.parts)
        tops = [t for t in tops if not any(o != t and o in t.parents for o in tops)]
        crates += tops
        for rs in sorted(base.rglob('*.rs')):
            if not any(t == rs.parent or t in rs.parents for t in tops):
                files.append(rs)
    return crates, files


def build(jobs):
    crates, files = plan()
    target = compare.unwind.load_target()
    ledger = compare.Ledger(target, compare.WORK / 'ledger.pickle')
    done = {h['name'] for h in ledger.harnesses}
    for crate in crates:
        if str(crate.relative_to(ROOT)) in done:
            continue
        print(json.dumps(compare.build(ledger, crate, jobs), sort_keys=True), flush=True)
        ledger.save()
    todo = [f for f in files if str(f.relative_to(ROOT)) not in done]
    for row in compare.rustc(ledger, todo, jobs):
        print(json.dumps(row, sort_keys=True), flush=True)
    ledger.save()


def copy_sources():
    """Exact-copy windows (registry exact-copies.json) and the source window each label names."""
    data = json.loads((ROOT / 'research/byte-windows/exact-copies.json').read_text())
    rows = data.get('windows', []) if isinstance(data, dict) else data
    out = {}
    for w in rows:
        label = str(w.get('label', ''))
        if label.startswith('exact copy of ') and ' (0x' in label:
            s = w['start']
            out[int(s, 16) if isinstance(s, str) else s] = int(label.split(' (0x', 1)[1].split(')', 1)[0], 16)
    return out


def report():
    target = compare.unwind.load_target()
    ledger = compare.Ledger(target, compare.WORK / 'ledger.pickle')
    bulk, variants, open_ = prior()
    reg = registry()
    rows, total = [], Counter()
    copies = copy_sources()
    old_path = HERE / 'results.tsv'
    old = {int(r['start'], 16): r for r in tsv(old_path)} if old_path.exists() else {}
    old_summary = json.loads((HERE / 'summary.json').read_text()) if (HERE / 'summary.json').exists() else {}

    def earlier_equal(s):
        return old.get(s, {}).get('source') == 'this-packet' and old[s]['result'] == 'equal'

    def direct(s):
        if s in bulk:
            return 'bulk', '+'.join(sorted(bulk[s]))
        if s in variants:
            return 'variants', '+'.join(sorted(variants[s]))
        if s in ledger.rows:
            return 'this-packet', compare.verdict(ledger.rows[s])
        return None, None

    for r in inventory():
        s = int(r['start_va'], 16)
        if s in bulk:
            source, result = 'bulk', '+'.join(sorted(bulk[s]))
        elif s in variants:
            source, result = 'variants', '+'.join(sorted(variants[s]))
        elif s in ledger.rows and not (compare.verdict(ledger.rows[s]) != 'equal' and earlier_equal(s)):
            source, result = 'this-packet', compare.verdict(ledger.rows[s])
        elif old.get(s, {}).get('source') == 'this-packet':
            source, result = 'this-packet-earlier', old[s]['result']
        elif s in copies and direct(copies[s])[1] == 'equal' and \
                compare.digest(target.frame(s)) == compare.digest(target.frame(copies[s])):
            source, result = f'copy-of-{copies[s]:x}:' + direct(copies[s])[0], 'equal'
        elif s in open_ and s in ledger.windows:
            source, result = 'bulk-open', '+'.join(sorted(open_[s]))
        elif s not in ledger.windows:
            source, result = '-', 'not-a-compared-complete-fde-window'
        else:
            source, result = '-', 'no-compiled-binding'
        harness = symbol = compiled = ''
        if source == 'this-packet-earlier':
            source, compiled, harness, symbol = 'this-packet', old[s]['compiled_record'], old[s]['harness'], old[s]['symbol']
        elif source == 'this-packet':
            compiled, best = next((k, v) for k, v in ledger.rows[s].items() if v[0] == result)
            harness, symbol = ledger.harnesses[best[1]]['name'], best[2]
        node = compare.digest(target.frame(s)) if s in target.fdes else ""
        total[(source, result)] += 1
        rows.append([r['start_va'], r['end_va'], r['set'], source, result, ';'.join(sorted(reg.get(s, ()))), node, compiled,
                     harness, symbol])
    with open(HERE / 'results.tsv', 'w', newline='') as f:
        w = csv.writer(f, delimiter='\t', lineterminator='\n')
        w.writerow(['start', 'end', 'set', 'source', 'result', 'packets', 'node_record', 'compiled_record', 'harness', 'symbol'])
        w.writerows(rows)
    summary = dict(target_sha256=compare.unwind.SHA256, inventory_rows=len(rows),
                   by_source_result={f'{a}:{b}': n for (a, b), n in sorted(total.items())},
                   unwind_equal=sum(n for (a, b), n in total.items() if b == 'equal'),
                   harnesses=[h for h in old_summary.get('harnesses', [])
                              if h['name'] not in {n['name'] for n in ledger.harnesses}] +
                             [dict(name=h['name'], bound=h['bound'], new_windows=h['new_windows'], note=h['note'])
                              for h in ledger.harnesses])
    (HERE / 'summary.json').write_text(json.dumps(summary, indent=1, sort_keys=True) + '\n')
    print(json.dumps(summary['by_source_result'], indent=1, sort_keys=True))


def check():
    """Recheck results.tsv against the node, the inventory and the bulk files, without a compiler."""
    target = compare.unwind.load_target()
    bulk, variants, open_ = prior()
    copies = copy_sources()
    rows = tsv(HERE / 'results.tsv')
    inv = inventory()
    assert [r['start'] for r in rows] == [r['start_va'] for r in inv], 'rows differ from the counted inventory'
    by = {int(r['start'], 16): r for r in rows}
    n = Counter()
    for s, r in by.items():
        node = compare.digest(target.frame(s)) if s in target.fdes else ''
        assert r['node_record'] == node, f'{s:x}: node record changed'
        if r['source'] == 'bulk':
            assert r['result'] == '+'.join(sorted(bulk[s])), f'{s:x}: bulk verdict'
        elif r['source'] == 'variants':
            assert s not in bulk and r['result'] == '+'.join(sorted(variants[s])), f'{s:x}: variants verdict'
        elif r['source'] == 'this-packet':
            assert s not in bulk and s not in variants and r['compiled_record'] and r['harness'], f'{s:x}: binding'
            if r['result'] == 'equal':
                assert r['compiled_record'] == node, f'{s:x}: compiled record is not the node record'
        elif r['source'].startswith('copy-of-'):
            src = int(r['source'][8:].split(':')[0], 16)
            assert copies[s] == src and by.get(src, {}).get('result', 'equal') == 'equal', f'{s:x}: copy source'
            assert node == compare.digest(target.frame(src)), f'{s:x}: copy record differs from its source'
        n[(r['source'].split(':')[-1] if r['source'].startswith('copy-of-') else r['source'], r['result'])] += 1
    controls = 0
    for s, r in by.items():
        if r['source'] == 'this-packet' and r['result'] == 'equal':
            frame = dict(target.frame(s))
            cfa = bytearray(frame['cfa'])
            cfa[-1] ^= 1
            frame['cfa'] = bytes(cfa)
            assert compare.digest(frame) != r['compiled_record'], f'{s:x}: control not rejected'
            frame = dict(target.frame(s), range=target.frame(s)['range'] + 1)
            assert compare.digest(frame) != r['compiled_record'], f'{s:x}: range control not rejected'
            controls += 2
    summary = json.loads((HERE / 'summary.json').read_text())
    assert summary['inventory_rows'] == len(rows)
    print('check ok', len(rows), 'rows;', controls, 'mutated-record controls rejected;',
          json.dumps({f'{a}:{b}': v for (a, b), v in sorted(n.items())}, sort_keys=True))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--plan', action='store_true')
    ap.add_argument('--build', action='store_true')
    ap.add_argument('--report', action='store_true')
    ap.add_argument('--check', action='store_true')
    ap.add_argument('--jobs', type=int, default=int(os.environ.get('CARGO_BUILD_JOBS', '3')))
    a = ap.parse_args()
    if a.plan:
        crates, files = plan()
        for c in crates:
            print('crate', c.relative_to(ROOT))
        for f in files:
            print('rustc', f.relative_to(ROOT))
    if a.build:
        build(a.jobs)
    if a.report:
        report()
    if a.check:
        check()


if __name__ == '__main__':
    main()
