"""Reconcile the mapped inventory, the counted function inventory and the registry of one component of node #115.

  reconcile.py           recompute the inventory columns, check every extent against the .eh_frame of #115
  reconcile.py --live    also list where the live registry differs from the pinned owner column
  reconcile.py --write   rewrite reconcile.tsv, pinning the owner column from the live registry
"""
import csv
import gzip
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
WI = ROOT / 'research/work-items'
sys.path.insert(0, str(ROOT / 'tools'))
HEAD = ['start', 'bytes', 'mapped', 'counted', 'registry_owner', 'reason']


def table(path):
    return list(csv.DictReader(path.open(), delimiter='\t'))


def live_owners():
    """start -> 'component' or 'component/dependency' of the registered window; owner table where there is none."""
    import byte_progress
    owners = {}
    with gzip.open(WI / 'RE-001-node115-function-owners/owners.tsv.gz', 'rt') as f:
        for row in csv.DictReader(f, delimiter='\t'):
            owners[int(row['start_va'], 16)] = f"unregistered ({row['owner'] or 'unknown'}, {row['class']})"
    for w in byte_progress.load_registry(ROOT)['windows']:
        if w.get('target') == 'node115':
            owners[w['start']] = w['component'] + (f"/{w['dependency']}" if w.get('dependency') else '')
    return owners


def reason(component, mapped, counted, owner):
    if mapped and counted:
        return 'both'
    if counted:
        return 'counted only: ' + ('registered to the component' if owner == component else 'inventory rule')
    if mapped:
        if owner.startswith('unregistered'):
            return 'mapped only: not registered'
        return 'mapped only: registered ' + ('as library code' if '/' in owner else 'to another component')
    return 'registered after the count'


def rows(component, mapped, counted, owners):
    starts = set(mapped) | set(counted) | {a for a, o in owners.items() if o == component}
    out = []
    for start in sorted(starts):
        size = mapped.get(start) or counted.get(start)
        if start in mapped and start in counted and mapped[start] != counted[start]:
            raise ValueError(f'{start:#x}: the inventories give two sizes')
        out.append([start, size, start in mapped, start in counted, owners.get(start, '-'),
                    reason(component, start in mapped, start in counted, owners.get(start, '-'))])
    return out


def main(here, component, mapped, counted, argv=None):
    import unwind_compare_115
    argv, path = sys.argv[1:] if argv is None else argv, Path(here) / 'reconcile.tsv'
    fdes = unwind_compare_115.load_target().fdes
    pinned = {} if '--write' in argv else {int(r['start'], 16): r['registry_owner'] for r in table(path)}
    live = live_owners() if {'--write', '--live'} & set(argv) else {}
    text = '\t'.join(HEAD) + '\n'
    tally = {}
    for start, size, m, c, owner, why in rows(component, mapped, counted, pinned or live):
        extent = fdes[start]['end'] - start
        if size not in (None, extent):
            raise ValueError(f'{start:#x}: {size} bytes listed, FDE has {extent}')
        text += '\t'.join([hex(start), str(extent), 'yes' if m else '-', 'yes' if c else '-', owner, why]) + '\n'
        n, b = tally.get(why, (0, 0))
        tally[why] = (n + 1, b + extent)
    if '--write' in argv:
        path.write_text(text)
    for why, (n, b) in sorted(tally.items()):
        print(f'{n:4} {b:7} B  {why}')
    print(f'{component}: mapped {len(mapped)}, counted {len(counted)}; every extent is a complete FDE')
    same = path.read_text() == text
    print('reconcile.tsv: ' + ('agrees' if same else 'DISAGREES'))
    if '--live' in argv:
        new = {a for a, o in live.items() if o == component} - set(pinned)
        moved = [(a, o, live.get(a, '-')) for a, o in sorted(pinned.items()) if live.get(a, '-') != o]
        print(f'live registry: {len(new)} first-party windows not listed, {len(moved)} owners changed')
        for a in sorted(new):
            print(f'  new {a:#x}')
        for a, old, now in moved:
            print(f'  {a:#x}: {old} -> {now}')
    return 0 if same else 1
