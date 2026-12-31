#!/usr/bin/env python3
"""RE-010 #3912: compiled unwind records for the action-wire functions of node #115 that had none.

  records.py take STEP DIR...   search the objects below DIR for functions of open.tsv and put their records into unwind.jsonl
  records.py --write            write open.tsv and summary.json from the registry and the ledgers of the current checkout
  records.py --check            compare every stored record with node #115, read the action-wire list of the registry again and
                                compare it with summary.json and open.tsv
  records.py --self-test        corruption controls

A compiled function stands for a function of #115 if it has the same size and its code is equal outside the relocation fields of the
object. Its FDE, CIE and exception table are kept as they are in the object, with their relocations. result is what
tools/unwind_compare_115.py says about the two records: equal, padding (up to four trailing DW_CFA_nop at the end of an object), or a
difference. The node is read as data and never run.
"""
from collections import Counter
import csv
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'tools/unwind_registry.py').is_file())
CLOSING = ROOT / 'research/work-items/RE-010-i3912-action-wire-closing-table'
sys.path[:0] = [str(ROOT / 'tools'), str(CLOSING)]
import close  # noqa: E402
import unwind_compare_115 as unwind  # noqa: E402
import unwind_registry  # noqa: E402

OWN, OPEN, SUMMARY = HERE / 'unwind.jsonl', HERE / 'open.tsv', HERE / 'summary.json'
LEDGER = f'research/work-items/{HERE.name}/unwind.jsonl'
GOOD = ('equal', 'padding')


def stored():
    return [json.loads(line) for line in OWN.read_text().splitlines()] if OWN.is_file() else []


def relocations(obj, section, lo, hi):
    return sorted([at - lo, kind, obj.symbol(sym), add] for at, (kind, sym, add) in obj.relocations(section).items() if lo <= at < hi)


def record(obj, name, shndx, offset, start, literal, result, step):
    """The unwind record of one compiled function, as it is in the object."""
    section, pos, end, (cie_blob, cie), cie_at = obj._sites[shndx, offset]
    row = dict(start=start, result=result, step=step, symbol=name, literal=literal, fde=obj.section(section)[pos:end].hex(),
               fde_relocations=relocations(obj, section, pos, end), cie=cie_blob.hex(),
               cie_relocations=relocations(obj, section, cie_at, cie_at + len(cie_blob)), lsda=None)
    pointer = obj.relocations(section).get(pos + 17) if cie['lsda_encoding'] is not None else None
    if pointer:
        table, at = obj.place(pointer)
        size = len(obj.frame(shndx, offset)['lsda'])
        row.update(lsda=obj.section(table)[at:at + size].hex(), lsda_relocations=relocations(obj, table, at, at + size))
    return row


def take(step, folders):
    target, sizes, found = unwind.load_target(), {}, {}
    for r in csv.DictReader(OPEN.open(), delimiter='\t'):
        sizes.setdefault(int(r['bytes']), []).append(int(r['start'], 16))
    blobs = {p.read_bytes() for folder in folders for p in sorted(Path(folder).rglob('*.o'))}
    for blob in sorted(b for b in blobs if b[:4] == b'\x7fELF'):
        obj = unwind.Object(blob)
        for names, shndx, offset, size in obj.functions():
            for start in sizes.get(size, ()):
                body, fields = obj.body(shndx, offset, size)
                code, literal = target.body(start, size), size - sum(width for _, width in fields)
                if literal < 8 or not (unwind.same_code(body, fields, code) and obj.relaxed(shndx, offset, body, code)):
                    continue
                frame = obj.frame(shndx, offset)
                result = unwind.cause(frame, target.frame(start)) if frame else None
                order = lambda x: GOOD.index(x) if x in GOOD else len(GOOD)
                if result and (start not in found or order(result) < order(found[start]['result'])):
                    found[start] = record(obj, names[0], shndx, offset, start, literal, result, step)
    print(step, len(blobs), 'objects:', ' '.join(f"{s:#x}={r['result']}" for s, r in sorted(found.items())) or 'no open function')
    rows = {r['start']: r for r in stored()}
    for start, row in found.items():
        if start not in rows or rows[start]['result'] != 'equal' and row['result'] in GOOD:
            rows[start] = row
    OWN.write_text(''.join(json.dumps(rows[s], sort_keys=True, separators=(',', ':')) + '\n' for s in sorted(rows)))


def verdict(node, row):
    """The result again, from the stored bytes alone."""
    start = row['start']
    made, want = unwind_registry.compiled_frame(row), node.unwind.frame(start)
    result = unwind.cause(made, want)
    if result == 'equal':  # Also with the link fields computed: every byte of the FDE and of the table must be the node's.
        why = close.filled(close.register.Layout(node.unwind), row)
        unwind.require(why is None, f'{start:#x}: {why}')
    return result


def measure(node):
    """(rows of the action-wire list, summary) from the registry as it is now."""
    listed = {s: w for s, w in close.registry().items() if w['component'] == 'action-wire' and not w.get('dependency')}
    keep = unwind_registry.COMPILED_RECORD_LEDGERS
    unwind_registry.COMPILED_RECORD_LEDGERS = tuple(p for p in keep if p != LEDGER)
    before = close.unwind_states(node)
    unwind_registry.COMPILED_RECORD_LEDGERS = keep
    own = {r['start']: r for r in stored()}
    first = {int(r['start'], 16) for r in close.load('functions.tsv') if r['unwind'] == 'none' and r['code'] != 'none'}
    rows, now = [], {}
    for start, w in sorted(listed.items()):
        unwind.require(node.ends.get(start) == w['end'], f'{start:#x}: the window is not the function')
        old, mine = before.get(start, 'none'), own.get(start, {}).get('result')
        now[start] = mine if mine in GOOD and old != 'equal' or mine and old == 'none' else old
        if now[start] == 'equal':
            continue
        state = close.frame_state(node, start, w['end'])
        rows.append(dict(start=hex(start), bytes=w['end'] - start, result=now[start], table=state['table'],
                         rule=state['frame'] if now[start] != 'padding' else '-', step=own.get(start, {}).get('step', '-'),
                         first_list=int(start in first)))
    table = lambda s: 'with table' if node.unwind.fdes[s]['lsda'] is not None else 'without table'
    count = lambda states: {k: n for k, n in sorted(Counter(f'{states.get(s, "none")}, {table(s)}' for s in listed).items())}
    return rows, {
        'target_sha256': unwind.SHA256, 'functions': len(listed), 'before': count(before), 'now': count(now),
        'stored': dict(sorted(Counter(r['result'] for r in own.values()).items())),
        'stored_and_not_in_the_list': sorted(hex(s) for s in own if s not in listed),
        'the_169': dict(sorted(Counter(now.get(s) or f"{own[s]['result'] if s in own else before.get(s, 'none')}, other owner"
                                       for s in first).items())),
    }


def text(rows):
    columns = ['start', 'bytes', 'result', 'table', 'rule', 'step', 'first_list']
    return '\n'.join('\t'.join(str(r[c]) for c in columns) for r in [dict(zip(columns, columns)), *rows]) + '\n'


def check(node):
    rows, results = stored(), Counter()
    for row in rows:
        result = verdict(node, row)
        unwind.require(result == row['result'], f"{row['start']:#x}: stored {row['result']}, compared {result}")
        results[result, 'with table' if row['lsda'] else 'without table'] += 1
    unwind.require(len({r['start'] for r in rows}) == len(rows) > 0, 'one row per function')
    print(len(rows), 'stored records compared:', {', '.join(k): n for k, n in sorted(results.items())})
    new, made = measure(node)
    print('action-wire list now:', made['functions'], 'functions;', made['now'])
    old = json.loads(SUMMARY.read_text())
    moved = [k for k in made if made[k] != old[k]] + ([] if text(new) == OPEN.read_text() else ['open.tsv'])
    print('since the snapshot:', 'changed: ' + ', '.join(moved) if moved else 'no change')
    return 0


def self_test(node):
    tried = Counter()
    rows = [r for r in stored() if r['result'] == 'equal']
    for row, other in zip(rows, rows[1:] + rows[:1]):
        for key, at in (('fde', -1), ('fde', 12), ('cie', -4), ('lsda', 3)):
            if row[key]:
                blob = bytearray.fromhex(row[key])
                blob[at] ^= 1
                try:
                    result = verdict(node, dict(row, **{key: blob.hex()}))
                except (ValueError, IndexError):
                    result = 'refused'
                unwind.require(result != 'equal', f"{row['start']:#x}: changed {key} not seen")
                tried[f'changed {key} seen'] += 1
        if node.unwind.frame(row['start'])['cfa'] != node.unwind.frame(other['start'])['cfa']:
            unwind.require(verdict(node, dict(row, start=other['start'])) != 'equal', 'record on another function')
            tried['record on another function seen'] += 1
    unwind.require(all(tried.values()) and len(tried) >= 4, 'controls ran')
    print('self-test', dict(tried))


def main():
    if sys.argv[1:2] == ['take']:
        return take(sys.argv[2], sys.argv[3:])
    unwind.require(sys.argv[1:] in (['--write'], ['--check'], ['--self-test']), __doc__)
    node = close.Node()
    if sys.argv[1] == '--self-test':
        return self_test(node)
    if sys.argv[1] == '--check':
        return check(node)
    rows, made = measure(node)
    OPEN.write_text(text(rows))
    SUMMARY.write_text(json.dumps(made, indent=1, sort_keys=True) + '\n')
    print(json.dumps(made, indent=1, sort_keys=True))


if __name__ == '__main__':
    sys.exit(main())
