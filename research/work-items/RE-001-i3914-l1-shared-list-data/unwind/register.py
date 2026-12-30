#!/usr/bin/env python3
"""Unwind and exception records of functions of the l1-shared list of node #115, from the objects that ../recipes.py kept.

Matching is RE-002-node115-unwind-data-windows/extract.py: a compiled function counts for a window when its record has the
window's hash, its size is the window's and its code is equal outside relocation fields, with at least 8 such bytes. Filling is
that packet's register.py, unchanged: the compiled bytes are kept, and the CIE pointer, pc_begin, the LSDA pointer and the type
entries are computed from node addresses. The result must equal the node.

  register.py --extract   records of the functions in functions.tsv from work/l1l-objects/*, to compiled.jsonl
  register.py --write     results.tsv, one verdict per function; and fde.bin, records.tsv and the shard for the frame records that no data
                          window holds yet. The index entry of the shard is made when it is landed
  register.py --check     fill and compare all records of compiled.jsonl again; results.tsv, fde.bin and the shard must come out equal
  register.py --self-test one changed byte in the code of a frame record or in an exception table must not come out as equal
"""
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
ITEMS = HERE.parents[1]
SHARD = ROOT / 'research/data-windows/l1-shared-list-unwind-eh-frame.json'
sys.dont_write_bytecode = True


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


R = module('unwind_register', ITEMS / 'RE-002-node115-unwind-data-windows/register.py')
R.PACKET = HERE.relative_to(ROOT).as_posix()
R.TAGS = {'.eh_frame': 'l1-list-fde', '.gcc_except_table': 'l1-list-lsda'}


def wanted():
    return [(int(a, 16), int(n)) for a, n in (line.split() for line in (HERE / 'functions.tsv').read_text(encoding="utf-8").splitlines()[1:])]


def compiled():
    return [json.loads(line) for line in (HERE / 'compiled.jsonl').read_text(encoding="utf-8").splitlines()]


def extract():
    ex = module('unwind_extract', ITEMS / 'RE-002-node115-unwind-data-windows/extract.py')
    same = ex.unwind.same_code
    ex.unwind.same_code = lambda body, masks, code: (
        len(body) - sum(width for _, width in masks) >= ex.compare.WEAK and same(body, masks, code))
    target, asked, rows = R.unwind.load_target(), {}, {}
    for start, _ in wanted():
        asked.setdefault(ex.compare.digest(target.frame(start)), []).append(start)
    for folder in sorted((ROOT / 'work/l1l-objects').iterdir()):
        found = ex.records([p.read_bytes() for p in sorted(folder.iterdir())], asked, target)
        for start, row in found.items():
            row.pop('symbol')
            rows.setdefault(start, {'start': row.pop('start'), 'build': folder.name, **row})
        print(folder.name, len(found), ' '.join(hex(s) for s in sorted(found)), flush=True)
    (HERE / 'compiled.jsonl').write_text(''.join(json.dumps(rows[s], separators=(',', ':')) + '\n' for s in sorted(rows)), encoding="utf-8")
    print('left:', ' '.join(hex(s) for s, _ in wanted() if s not in rows))


def fill(row, layout, owner=('l1-shared', None)):
    """records.tsv lines of one compiled record, or the reason why it does not equal the node."""
    made = R.from_object(row, layout)
    return made if isinstance(made, str) else R.lines_for(row['start'], made, owner, layout)


def results(layout, rows):
    out, seen = ['start\tbytes\tresult\tfde_bytes\ttable_bytes\tbuild'], {}
    for row in rows:
        made = fill(row, layout)
        seen[row['start']] = made if isinstance(made, str) else 'equal', [] if isinstance(made, str) else [len(m[2]) for m in made], row['build']
    for start, size in wanted():
        result, sizes, build = seen.get(start, ('no record', [], '-'))
        out.append('\t'.join([hex(start), str(size), result, *(str(n) for n in (sizes + [0, 0])[:2]), build]))
    return '\n'.join(out) + '\n'


def outputs(layout, rows, owners):
    """fde.bin, records.tsv and the shard text for the frame records of the functions in `owners`."""
    lines = [line for row in rows if row['start'] in owners for line in fill(row, layout, owners[row['start']]) if line[0] == '.eh_frame']
    files, shards = R.outputs(layout, sorted(lines, key=lambda r: r[1]), R.Counter())
    return {HERE / 'fde.bin': files['fde.bin'], HERE / 'records.tsv': files['records.tsv'], SHARD: R.compact(shards[R.SHARDS['.eh_frame']]).encode()}


def write():
    layout, windows, rows = R.Layout(R.unwind.load_target()), R.text_windows(), compiled()
    (HERE / 'results.tsv').write_text(results(layout, rows), encoding="utf-8")
    R.SHARDS = {**R.SHARDS, '.eh_frame': SHARD.relative_to(ROOT).as_posix()}
    taken, frames, owners = R.other_data_windows(), layout.target.fdes, {}
    for row in rows:
        start = row['start']
        place = frames[start]['fde']
        if start in windows and not isinstance(fill(row, layout), str) and not R.overlaps(taken, place, place + len(row['fde']) // 2):
            owners[start] = windows[start][1:]
    for path, blob in outputs(layout, rows, owners).items():
        path.write_bytes(blob)
    print((HERE / 'results.tsv').read_text(encoding="utf-8"), 'frame records registered here:', ' '.join(map(hex, owners)))


def check():
    layout, rows = R.Layout(R.unwind.load_target()), compiled()
    R.SHARDS = {**R.SHARDS, '.eh_frame': SHARD.relative_to(ROOT).as_posix()}
    text = results(layout, rows)
    R.unwind.require((HERE / 'results.tsv').read_text(encoding="utf-8") == text, 'results.tsv differs')
    owners = {}
    for line in (HERE / 'records.tsv').read_text(encoding="utf-8").splitlines()[1:]:
        _, _, _, start, component, dependency, _ = line.split('\t')
        owners[int(start, 16)] = component, None if dependency == '-' else dependency
    for path, blob in outputs(layout, rows, owners).items():
        R.unwind.require(path.read_bytes() == blob, f'{path.name} differs')
    equal = sum(line.split('\t')[2] == 'equal' for line in text.splitlines()[1:])
    print(f'{equal} of {len(wanted())} compiled records equal the node after filling; {len(owners)} registered here; files reproduce')


def self_test():
    layout, refused = R.Layout(R.unwind.load_target()), 0
    flip = lambda blob, at: (blob[:2 * at] + f'{int(blob[2 * at:2 * at + 2], 16) ^ 1:02x}' + blob[2 * at + 2:])  # noqa: E731
    for row in compiled():
        R.unwind.require(not isinstance(fill(row, layout), str), f'{row["start"]:#x} is not equal')
        changed = [{**row, 'fde': flip(row['fde'], len(row['fde']) // 2 - 5)}]
        if row['lsda']:
            changed.append({**row, 'lsda': flip(row['lsda'], 5)})
        for bad in changed:
            R.unwind.require(isinstance(fill(bad, layout), str), f'{row["start"]:#x}: a changed record is accepted')
            refused += 1
    print(f'{refused} changed records refused')
    return refused


if __name__ == '__main__':
    mode = {'--extract': extract, '--write': write, '--check': check, '--self-test': self_test}.get(sys.argv[1] if len(sys.argv) == 2 else '')
    if not mode:
        raise SystemExit(__doc__)
    mode()
