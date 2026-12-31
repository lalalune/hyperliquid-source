#!/usr/bin/env python3
"""Unwind and exception records of l1-shared functions of node #115, from the objects that ../recipes.py kept.

Matching is RE-002-node115-unwind-data-windows/extract.py: a compiled function counts for a window when its record has the
window's hash, its size is the window's and its code is equal outside relocation fields, with at least 8 such bytes. Filling
and checks are that packet's register.py, unchanged: the compiled bytes are kept, and the CIE pointer, pc_begin, the
LSDA pointer and the type entries are computed from node addresses. The result must equal the node.

  register.py --extract          records of wanted functions from work/l1s-objects/*, to work/l1s-unwind/extract
  register.py                    packet files, the two shards and their pins
  register.py --check            recompute everything from the committed files
  register.py --refresh-owners   owners again from the registered .text windows
  register.py --drop-registered  remove functions whose records another shard has registered meanwhile
  register.py --self-test        changed inputs must give other bytes than the node has
"""
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
ITEMS = HERE.parents[1]
sys.dont_write_bytecode = True


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


SWEEP = module('sweep_register', ITEMS / 'RE-002-i11364-sweep-unwind-data-windows/register.py')
R, self_test = SWEEP.R, SWEEP.self_test
R.HERE = HERE
R.EXTRACT = ROOT / 'work/l1s-unwind/extract'
R.PACKET = HERE.relative_to(ROOT).as_posix()
R.SHARDS = {'.eh_frame': 'research/data-windows/fp-l1-shared-i3914-unwind-eh-frame.json',
            '.gcc_except_table': 'research/data-windows/fp-l1-shared-i3914-unwind-gcc-except-table.json'}
R.TAGS = {'.eh_frame': 'i3914-fde', '.gcc_except_table': 'i3914-lsda'}


def extract():
    ex = module('unwind_extract', ITEMS / 'RE-002-node115-unwind-data-windows/extract.py')
    same = ex.unwind.same_code
    ex.unwind.same_code = lambda body, masks, code: (
        len(body) - sum(width for _, width in masks) >= ex.compare.WEAK and same(body, masks, code))
    target, taken = R.unwind.load_target(), R.other_data_windows()
    wanted = {}
    for start, (_, component, _) in R.text_windows().items():
        fde = target.fdes.get(start)
        if component == 'l1-shared' and fde and not R.overlaps(taken, fde['fde'], fde['fde'] + 4):
            wanted.setdefault(ex.compare.digest(target.frame(start)), []).append(start)
    print(sum(map(len, wanted.values())), 'records wanted', flush=True)
    R.EXTRACT.mkdir(parents=True, exist_ok=True)
    for old in R.EXTRACT.glob('*.json'):
        old.unlink()
    for folder in sorted((ROOT / 'work/l1s-objects').iterdir()):
        rows = ex.records([p.read_bytes() for p in sorted(folder.iterdir())], wanted, target)
        if rows:
            (R.EXTRACT / f'{folder.name}.json').write_text(json.dumps(dict(harness=folder.name, records=[rows[s] for s in sorted(rows)])) + '\n')
            for ident in {r['record'] for r in rows.values()}:
                wanted[ident] = [s for s in wanted[ident] if s not in rows]
        print(folder.name, len(rows), ' '.join(hex(s) for s in sorted(rows)), flush=True)
    print('left:', ' '.join(hex(s) for s in sorted(s for v in wanted.values() for s in v)), flush=True)


def drop_registered():
    layout, windows, taken = R.Layout(R.unwind.load_target()), R.text_windows(), R.other_data_windows()
    rows, _ = R.committed(layout, windows, refresh=True)
    gone = {r[3] for r in rows if R.overlaps(taken, r[1], r[1] + len(r[2]))}
    R.write(*R.outputs(layout, [r for r in rows if r[3] not in gone], R.Counter()))
    print(len(gone), 'functions dropped', ' '.join(map(hex, sorted(gone))), flush=True)


if __name__ == '__main__':
    if '--extract' in sys.argv:
        extract()
    elif '--drop-registered' in sys.argv:
        drop_registered()
    elif '--self-test' in sys.argv:
        LAYOUT = R.Layout(R.unwind.load_target())
        self_test(LAYOUT, R.committed(LAYOUT, R.text_windows())[0])
    else:
        R.main()
