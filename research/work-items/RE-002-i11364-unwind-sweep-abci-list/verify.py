#!/usr/bin/env python3
"""Unwind verdicts for functions of the abci and action-dispatch lists that no shared ledger held, from compiled records kept as bytes.

  verify.py               compute every row of results.tsv again from compiled.jsonl and node #115, then refuse changed inputs
  verify.py --extract     compiled.jsonl from the objects of capture.py in work/abci-list-objects
  verify.py --write       results.tsv

tools/unwind_registry.py reads results.tsv. A record is kept only from an object whose function has the node's code: the same size, equal
bytes outside its relocation fields, and at least eight such bytes (one jump is taken by its symbol instead). Nothing of the node is run. New code, MIT.
"""
import collections
import csv
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'AGENTS.md').is_file())
ITEMS = ROOT / 'research/work-items'
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_registry as registry  # noqa: E402

uc, require = registry.uc, registry.require
COLUMNS = 'start result record list build'.split()
# A jump of five bytes, which its code cannot identify: the function of RE-009-node115-abci-two-maps that its window names.
NAMED = {0x2330440: 'Rows$u20$as$u20$entry..model..Visit$GT$5visit'}
LISTS = {'abci': 'RE-009-node115-abci-binary-inventory', 'action-dispatch': 'RE-010-node115-action-dispatch-binary-inventory'}


def asked():
    """Functions that measure.json of the two lists named without a verdict: start -> list."""
    return {int(a, 16): name for name, packet in LISTS.items()
            for a in json.loads((ITEMS / packet / 'measure.json').read_text())['unwind_not_equal']['no verdict']}


def compiled():
    rows = [json.loads(line) for line in (HERE / 'compiled.jsonl').read_text().splitlines() if line.strip()]
    out = {}
    for r in rows:
        if r['start'] in out:
            raise SystemExit('compiled.jsonl lists %#x twice' % r['start'])
        out[r['start']] = r
    return out


def verdict(target, start, row):
    """equal; padding if only the four zero bytes that end an object's record differ; otherwise the field that differs."""
    ours, node = registry.compiled_frame(row), target.frame(start)
    digest = registry.frame_digest(ours)
    if digest == registry.frame_digest(node):
        return 'equal', digest
    long, short = sorted((ours['cfa'], node['cfa']), key=len, reverse=True)
    if long == short + bytes(4) and registry.frame_digest({**ours, 'cfa': node['cfa']}) == registry.frame_digest(node):
        return 'padding', digest
    return uc.cause(ours, node), digest


def table(target, rows, lists):
    return [[f'{s:#x}', *verdict(target, s, r), lists.get(s, 'settled since'), r['build']] for s, r in sorted(rows.items())]


def text(body):
    return '\n'.join('\t'.join(r) for r in [COLUMNS, *body]) + '\n'


def extract():
    spec = importlib.util.spec_from_file_location('unwind_extract', ITEMS / 'RE-002-node115-unwind-data-windows/extract.py')
    ex = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ex)
    target, sizes, found = uc.load_target(), collections.defaultdict(list), {}
    for start in asked():
        sizes[target.fdes[start]['end'] - start].append(start)
    packets = [line.split('\t')[0] for line in (HERE / 'recipes.tsv').read_text().splitlines()[1:]]
    for path in (p for name in packets for p in sorted((ROOT / 'work/abci-list-objects' / name).glob('*.o'))):
        try:
            obj = uc.Object(path.read_bytes())
            functions = list(obj.functions())
        except (ValueError, KeyError, IndexError):
            continue
        for names, section, offset, size in functions:
            for start in sizes.get(size, ()):
                if found.get(start, ('',))[0] == 'equal':
                    continue
                body, masks = obj.body(section, offset, size)
                code = target.body(start, size)
                if start in NAMED:
                    known = NAMED[start] in names[0]
                else:
                    known = size - sum(w for _, w in masks) >= ex.compare.WEAK
                if not known or not (uc.same_code(body, masks, code) and obj.relaxed(section, offset, body, code)):
                    continue
                frame = obj.frame(section, offset)
                if frame:
                    row = {'start': start, **parts(ex, obj, names, section, offset, frame), 'build': path.parent.name}
                    result = verdict(target, start, row)[0]
                    if start not in found or result == 'equal':
                        found[start] = result, row
    (HERE / 'compiled.jsonl').write_text(''.join(json.dumps(found[s][1], separators=(',', ':')) + '\n' for s in sorted(found)))
    print('kept', len(found), '| left', ' '.join(f'{s:#x}' for s in sorted(asked()) if s not in found))


def parts(ex, obj, names, section, offset, frame):
    """The record, its common part and the exception table as they are in the object, with their relocation fields."""
    at, pos, end, (blob, cie), cie_at = obj._sites[section, offset]
    row = {'symbol': names[0], 'fde': obj.section(at)[pos:end].hex(), 'cie': blob.hex(),
           'cie_relocations': ex.fields(obj, at, cie_at, cie_at + len(blob)), 'lsda': None}
    rels = obj.relocations(at)
    if cie['lsda_encoding'] is not None and pos + 17 in rels:
        sec, start = obj.place(rels[pos + 17])
        size = len(frame['lsda'])
        row.update(lsda=obj.section(sec)[start:start + size].hex(), lsda_relocations=ex.fields(obj, sec, start, start + size))
    return row


def controls(target, rows):
    """A changed byte in the frame program or in the exception table must not be accepted."""
    refused = 0
    for start, row in rows.items():
        program = 17 + int(row['fde'][32:34], 16)      # after the augmentation data, whose length is at byte 16
        for key, at in (('fde', 2 * program + 1), ('lsda', 9)):
            if row[key]:
                bad = {**row, key: row[key][:at] + f'{int(row[key][at], 16) ^ 1:x}' + row[key][at + 1:]}
                try:
                    result = verdict(target, start, bad)[0]
                except (ValueError, IndexError):
                    result = 'refused'
                require(result not in ('equal', 'padding'), f'{start:#x}: a changed {key} is accepted')
                refused += 1
    return refused


def main(argv):
    if argv == ['--extract']:
        return extract()
    target, rows = uc.load_target(), compiled()
    path = HERE / 'results.tsv'
    lists = {int(r['start'], 16): r['list'] for r in csv.DictReader(path.open(), delimiter='\t')} if path.is_file() else {}
    body = table(target, rows, {**lists, **asked()})
    if argv == ['--write']:
        path.write_text(text(body))
    require(path.read_text() == text(body), 'results.tsv does not follow from the records')
    print(f'{len(body)} functions', dict(sorted(collections.Counter(f'{r[3]} {r[1]}' for r in body).items())))
    require(all(r[1] in ('equal', 'padding') for r in body), 'a record differs')
    print(controls(target, rows), 'changed records refused')


if __name__ == '__main__':
    main(sys.argv[1:])
