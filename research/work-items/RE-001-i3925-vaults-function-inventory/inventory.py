"""Closed function inventory of the vaults component in node #115 (issue #3925).

Universe: every FDE extent that the owner ledger (RE-001-i3925-vaults-owner-ledger), the central owners table
(RE-001-node115-function-owners/owners.tsv.gz) or the window registry assigns to vaults.
Owner of each function, first rule that applies:
  1. decisions.tsv (explicit, with reason);
  2. the owner ledger when its owner is definite (no question mark, not unsettled);
  3. the registered component (snapshot column of inventory.tsv; --refresh reads the live registry);
  4. the owners table.
The inventory is the set whose final owner is vaults.

  python3 inventory.py            check that inventory.tsv follows from the inputs (exit 1 otherwise)
  python3 inventory.py --refresh  rebuild inventory.tsv from the live registry and the local catalogue
  python3 inventory.py --moves    list registered windows whose component differs from the decided owner
"""
import csv, gzip, io, json, sys, collections
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
LEDGER = ROOT / 'research/work-items/RE-001-i3925-vaults-owner-ledger/ledger.tsv'
OWNERS = ROOT / 'research/work-items/RE-001-node115-function-owners/owners.tsv.gz'
COLS = ['start', 'end', 'bytes', 'owner', 'rule', 'reason', 'registered', 'window_id', 'state']


def tsv(path):
    return list(csv.DictReader(io.StringIO(path.read_text()), delimiter='\t'))


def owners_table():
    with gzip.open(OWNERS, 'rt') as f:
        return {int(r['start_va'], 16): r for r in csv.DictReader(f, delimiter='\t')}


def live_registry():
    reg = {}
    for f in [ROOT / 'research/byte-windows.json'] + sorted((ROOT / 'research/byte-windows').glob('*.json')):
        d = json.loads(f.read_text())
        for w in (d.get('windows', []) if isinstance(d, dict) else d):
            if w.get('target', 'node115') != 'node115':
                continue
            s = w['start']
            s = int(s, 16) if isinstance(s, str) else s
            reg.setdefault(s, []).append(w)
    return reg


STATES = ('raw-equal', 'relocation-only', 'differs', 'extent-mismatch', 'uncompared')


def catalogue_states():
    p = ROOT / 'research/catalogue/byte-coverage.json'
    out = {}
    for w in json.loads(p.read_text())['windows']:
        if w.get('target') != 'node115':
            continue
        if w['raw_equal_bytes'] == w['bytes']:
            out[w['id']] = 'raw-equal'
        elif w['equal_non_relocation_bytes'] == w['non_relocation_bytes']:
            out[w['id']] = 'relocation-only'
        else:
            out[w['id']] = 'differs'
    return out


def norm(owner):
    o = owner.replace('component:', '')
    return o


def definite(owner):
    return owner and '?' not in owner and owner != 'unsettled'


def decide(fdes, ledger, decisions, registered):
    """registered: start -> component (or '')."""
    universe = set(s for s, r in fdes.items() if norm(r['owner']) == 'vaults')
    universe |= set(s for s, r in ledger.items() if r['owner'] == 'vaults')
    universe |= set(s for s, c in registered.items() if c == 'vaults')
    universe |= set(decisions)
    rows = {}
    for s in sorted(universe):
        fde = fdes[s]
        if s in decisions:
            owner, rule, why = decisions[s]['owner'], 'decision', decisions[s]['reason']
        elif s in ledger and definite(ledger[s]['owner']):
            owner, rule, why = ledger[s]['owner'], 'ledger', ledger[s]['note']
        elif registered.get(s):
            owner, rule, why = registered[s], 'registered', 'no definite ledger owner; registry component kept'
        else:
            owner, rule, why = norm(fde['owner']) or 'unknown', 'owners-table', fde['rule'] + ': ' + fde['evidence']
        rows[s] = dict(start=hex(s), end=fde['end_va'], bytes=fde['size'], owner=owner, rule=rule,
                       reason=why.replace('\t', ' '), registered=registered.get(s, ''))
    return rows


def load_inputs():
    fdes = owners_table()
    ledger = {int(r['start'], 16): r for r in tsv(LEDGER)}
    decisions = {int(r['start'], 16): r for r in tsv(HERE / 'decisions.tsv')}
    for s in list(ledger) + list(decisions):
        if s not in fdes:
            raise SystemExit(f'{hex(s)} is not an FDE start in owners.tsv.gz')
    return fdes, ledger, decisions


def summary(rows):
    inv = [r for r in rows if r['owner'] == 'vaults']
    c = collections.Counter(r['state'] for r in inv)
    print(f'universe {len(rows)} functions; vaults {len(inv)} functions {sum(int(r["bytes"]) for r in inv)} B')
    for k in STATES:
        sel = [r for r in inv if r['state'] == k]
        print(f'  {k}: {len(sel)} functions {sum(int(r["bytes"]) for r in sel)} B')
    print('  by rule:', dict(collections.Counter(r['rule'] for r in inv)))
    out = collections.Counter(r['owner'] for r in rows if r['owner'] != 'vaults')
    print('elsewhere:', dict(out.most_common()))
    return inv


def main(argv):
    fdes, ledger, decisions = load_inputs()
    path = HERE / 'inventory.tsv'
    if '--refresh' in argv:
        reg = live_registry()
        comp = {s: ws[0]['component'] for s, ws in reg.items()}
        states = catalogue_states()
        rows = decide(fdes, ledger, decisions, comp)
        out = []
        for s, r in rows.items():
            ws = [w for w in reg.get(s, []) if w['component'] == r['registered']]
            r['window_id'] = ws[0]['id'] if ws else ''
            if not ws:
                r['state'] = 'uncompared'
            elif ws[0].get('comparison_mode') == 'extent-mismatch':
                r['state'] = 'extent-mismatch'
            else:
                r['state'] = states.get(r['window_id'], 'unknown')
            out.append(r)
        text = '\t'.join(COLS) + '\n' + ''.join('\t'.join(str(r[c]) for c in COLS) + '\n' for r in out)
        path.write_text(text)
        summary(out)
        return 0
    stored = tsv(path)
    reg = {int(r['start'], 16): r['registered'] for r in stored if r['registered']}
    rows = decide(fdes, ledger, decisions, reg)
    bad = 0
    if len(rows) != len(stored):
        print(f'row count {len(rows)} != stored {len(stored)}'); bad += 1
    for r in stored:
        s = int(r['start'], 16)
        d = rows.get(s)
        if d is None or any(str(d[c]) != r[c] for c in ('end', 'bytes', 'owner', 'rule')):
            print('mismatch', r['start'], d and d['owner'], r['owner']); bad += 1
        if r['state'] not in STATES:
            print('bad state', r['start'], r['state']); bad += 1
        if (r['state'] == 'uncompared') != (r['window_id'] == ''):
            print('state/window disagree', r['start']); bad += 1
    if '--moves' in argv:
        live = live_registry()
        pending = 0
        for r in stored:
            s = int(r['start'], 16)
            for w in live.get(s, []):
                if r['owner'] == 'dependency' and w.get('dependency'):
                    continue
                if w['component'] != r['owner'] and (w['component'] == 'vaults' or r['owner'] == 'vaults'):
                    print('move', r['start'], w['id'], w['component'], '->', r['owner'])
                    pending += 1
        print('registered windows whose component differs from the decided owner:', pending)
    inv = summary(stored)
    print('check', 'FAILED' if bad else 'ok')
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
