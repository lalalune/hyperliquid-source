#!/usr/bin/env python3
"""RE-002 #11364: keep the compiled unwind records of windows that the unwind sweeps bind.

The sweeps (RE-002-i11364-unwind-sweep-w1 and -w3, and RE-002-i11364-build-variants) kept one hash per compiled record. This script runs their
builds again and stores the record bytes as they are in the object, with their relocations, through the matcher of
RE-002-node115-unwind-data-windows/extract.py: a compiled function counts for a window when its record has the
window's hash, its size is the window's, and its code is equal outside relocation fields.

  extract.py plan                    the builds that gave most equal windows, as OUT/{variants,files,crates,commands}.txt
  extract.py variants LIST           recipes of RE-002-i11364-build-variants/builds.json
  extract.py files LIST              standalone source files, one rustc each
  extract.py crates LIST             harness crates with the rematch profile and a unit count (sweep.py of the w3 packet)
  extract.py commands LIST [--limit SECONDS]   build commands of packet READMEs (sweep.py, isolated)

Harness crates with their own settings are not built here: RE-002-i11364-elf-layout-data-w3-unwind-rebuilds does that.

Wanted: registered windows over one complete FDE whose .eh_frame record is in no data window yet. The windows of
the bulk comparison are left to RE-002-node115-unwind-data-windows, which works through that list. A window with
fewer than 8 code bytes outside relocation fields does not identify its function and is not taken.
Records go to work/sweep-unwind-data/extract/, one JSON per build. The node is only parsed.
"""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import json
import os
from pathlib import Path
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
OUT = ROOT / 'work/sweep-unwind-data'


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


sys.path.insert(0, str(ITEMS / 'RE-002-i11364-unwind-sweep-w3'))
import sweep  # noqa: E402

REGISTER = module('unwind_register', ITEMS / 'RE-002-node115-unwind-data-windows/register.py')
EXTRACT = module('unwind_extract', ITEMS / 'RE-002-node115-unwind-data-windows/extract.py')
compare, unwind, w1 = sweep.compare, sweep.unwind, sweep.w1
VARIANTS = ITEMS / 'RE-002-i11364-build-variants'
SHARDS = {'.eh_frame': 'research/data-windows/sweep-unwind-eh-frame.json',
          '.gcc_except_table': 'research/data-windows/sweep-unwind-gcc-except-table.json'}


def wanted_starts(target):
    """Compared windows without a registered .eh_frame record, outside the bulk comparison."""
    REGISTER.SHARDS = SHARDS
    taken = REGISTER.other_data_windows()
    bulk = {start for rows in EXTRACT.assignments().values() for start, _, _ in rows}
    return [s for s in compare.Ledger(target, OUT / 'none.pickle').windows
            if s not in bulk and not REGISTER.overlaps(taken, target.fdes[s]['fde'], target.fdes[s]['fde'] + 4)]


class Keeper:
    """Wraps Ledger.add_objects: every object that a build gives is also searched for wanted records."""

    def __init__(self, target):
        self.target, self.wanted = target, {}
        (OUT / 'extract').mkdir(parents=True, exist_ok=True)
        have = {r['start'] for p in sorted((OUT / 'extract').glob('*.json')) for r in json.loads(p.read_text())['records']}
        for start in wanted_starts(target):
            if start not in have:
                self.wanted.setdefault(compare.digest(target.frame(start)), []).append(start)
        print(sum(map(len, self.wanted.values())), 'records wanted,', len(have), 'kept before', flush=True)

    def keep(self, name, blobs):
        same = EXTRACT.unwind.same_code
        EXTRACT.unwind.same_code = lambda body, masks, code: (
            len(body) - sum(width for _, width in masks) >= compare.WEAK and same(body, masks, code))
        try:
            rows = EXTRACT.records(blobs, self.wanted, self.target)
        finally:
            EXTRACT.unwind.same_code = same
        if rows:
            path = OUT / 'extract' / (EXTRACT.slug(name)[:200] + '.json')
            old = json.loads(path.read_text())['records'] if path.exists() else []
            path.write_text(json.dumps(dict(harness=name, records=old + [rows[s] for s in sorted(rows)])) + '\n')
            for ident in {r['record'] for r in rows.values()}:
                self.wanted[ident] = [s for s in self.wanted[ident] if s not in rows]
        print(f'kept {len(rows)}: {name}', flush=True)

    @staticmethod
    def readable(name, blobs):
        """Objects that parse. A README build killed at its time limit can leave a truncated one."""
        good = []
        for blob in blobs:
            try:
                EXTRACT.unwind.Object(blob)
                good.append(blob)
            except (ValueError, struct.error) as error:
                print(f'object left out ({error}): {name}', flush=True)
        return good

    def ledger(self, make):
        def made(target, prior):
            ledger = make(target, prior)
            add = ledger.add_objects

            def add_objects(name, blobs, note='', seconds=0):
                blobs = self.readable(name, blobs)
                self.keep(name, blobs)
                return add(name, blobs, note, seconds)
            ledger.add_objects = add_objects
            return ledger
        return made


def plan(target):
    """Builds of the sweep ledgers by the number of wanted windows they bound with an equal record."""
    wanted, count = set(wanted_starts(target)), Counter()
    for path in sorted((*ITEMS.glob('RE-002-i11364-unwind-sweep-*/results.tsv'), VARIANTS / 'results.tsv')):
        head, *lines = [line.split('\t') for line in path.read_text().splitlines()]
        for row in (dict(zip(head, line)) for line in lines) if 'build' in head else ():
            if row['result'] == 'equal' and int(row['start'], 16) in wanted:
                count[row['build']] += 1
    lists, recipes = dict(variants=[], files=[], crates=[], commands=[]), json.loads((VARIANTS / 'builds.json').read_text())
    for name in recipes:
        lists['variants'].append((name, sum(n for build, n in count.items() if build.split('@')[0] == name)))
    lists['variants'].sort(key=lambda row: -row[1])
    for name, n in count.most_common():
        base = name.split('@')[0]
        if name.endswith(' (README commands)'):
            lists['commands'].append((name.split('/')[-1].split(' ')[0], n))
        elif name.endswith('.rs') and (ROOT / name).is_file():
            lists['files'].append((name, n))
        elif '@' in name and (ROOT / base / 'Cargo.toml').is_file():
            lists['crates'].append((name, n))
    for kind, rows in lists.items():
        (OUT / f'{kind}.txt').write_text(''.join(name + '\n' for name, n in rows if n))
        print(kind, len(rows), 'builds', sum(n for _, n in rows), 'windows')


def variants(target, names):
    """Runs the recipes one after another on four CPUs, whatever job count they ask for."""
    os.sched_setaffinity(0, sorted(os.sched_getaffinity(0))[:4])
    recipes = module('build_variants', VARIANTS / 'verify.py')
    recipes.WORK = OUT / 'variants'
    plans = json.loads((VARIANTS / 'builds.json').read_text())
    ledger = w1.make_filtered_ledger(target, sweep.others(target))
    for name in names:
        plan = dict(plans[name], command=[word.replace('JOBS=16', 'JOBS=4') for word in plans[name]['command']])
        try:
            recipes.build(ledger, name, plan)
        except ValueError as error:
            print(f'failed: {error}', flush=True)


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in ('plan', 'variants', 'files', 'crates', 'commands'):
        sys.exit(__doc__)
    target = unwind.load_target()
    OUT.mkdir(parents=True, exist_ok=True)
    if sys.argv[1] == 'plan':
        return plan(target)
    keeper = Keeper(target)
    if sys.argv[1] == 'files':
        with tempfile.TemporaryDirectory(dir=OUT) as folder, ThreadPoolExecutor(4) as pool:
            names = Path(sys.argv[2]).read_text().split()
            for name, (blob, _) in zip(names, pool.map(
                    lambda item: compare.compile_file(ROOT / item[1], Path(folder) / f'{item[0]}.o'), enumerate(names))):
                keeper.keep(name, [blob] if blob else [])
        return None
    w1.make_filtered_ledger = keeper.ledger(w1.make_filtered_ledger)
    if sys.argv[1] == 'variants':
        return variants(target, Path(sys.argv[2]).read_text().split())
    sys.argv = ['sweep.py', sys.argv[1], sys.argv[2], str(OUT / sys.argv[1]), *sys.argv[3:]]
    return sweep.main()


if __name__ == '__main__':
    main()
