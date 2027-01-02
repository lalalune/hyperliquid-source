#!/usr/bin/env python3
"""Rule 1 of issue #11362 for the types that a first-party source file proves: which windows lose their dependency tag.

tag_moves.py            check tag-moves.tsv against the target and the registry
tag_moves.py --write    add the windows of the current registry that the rule selects and that are still tagged (about four minutes)

A window is in the table when
  1. it is one whole function that carried a dependency tag;
  2. the function loads the length error of exactly one type, "struct T with N elements" or "struct variant T::V with N elements"
     (a relocated {pointer, length} pair or an address and length in registers), and no such text of a second type;
  3. type-owners.tsv has T with basis `file`, and a panic Location in the target names that file.
The library generic around such a visitor (rmp-serde, serde_json, serde Content) is compiled for T alone, so the body is T's code.
Callers are not used. The target is read as data, never executed.
"""
import argparse, collections, csv, hashlib, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path[:0] = [str(PACKET), str(ROOT / 'tools')]
import decode  # noqa: E402
from byte_progress import load_registry  # noqa: E402
from features import COUNTED  # noqa: E402
from type_table import FILES  # noqa: E402

TABLE = PACKET / 'tag-moves.tsv'
FIELDS = ('start_va', 'end_va', 'window_id', 'target_body_sha256', 'type_text', 'source_file', 'old_component', 'old_dependency', 'owner')
# Selected by the rule, but another packet reviewed the tag one by one. They wait for one decision; see README.md.
KEPT = {'node115-fp-w3-exp-121-struct-staticconfig-17785d0': 'RE-015-node115-constants-denominator',
        'node115-abci-tracker-json-1e68620': 'RE-001-node115-foundation-serde-dependency-tags',
        'node115-abci-tracker-json-1f89dd0': 'RE-001-node115-foundation-serde-dependency-tags'}


class Target:
    def __init__(self):
        decode._start()
        self.image = decode._IMAGE
        self.ends = {a: e for a, e, _ in decode.extents()}
        self.paths = {loc[0] for p in self.image.relative if (loc := self.image.location(p))}

    def texts(self, start):
        """Length error texts that a function loads."""
        (_, _, _, _, _, refs, texts, _, whole), = decode._decode([(start, self.ends[start], 0)])
        if not (whole):
            raise AssertionError(hex(start))
        found = {t for _, _, t in texts} | {self.image.slice_at(to) for _, kind, to in refs if kind == 'lea'}
        return sorted(t for t in found if t and COUNTED.fullmatch(t))

    def body(self, start):
        return self.image.read('.text', start, self.ends[start] - start)


def owners():
    with (PACKET / 'type-owners.tsv').open() as fh:
        return {r['type']: r['owner'].split(':', 1)[1] for r in csv.DictReader(fh, delimiter='\t') if r['basis'] == 'file'}


def claim(texts, types, paths):
    """(type, text, file) when the texts of a function prove one owner, else None."""
    named = {COUNTED.fullmatch(t)[1] for t in texts}
    if len(texts) != 1 or len(named) != 1:
        return None
    kind, = named
    if kind not in types or FILES[kind] not in paths:
        return None
    return kind, texts[0], FILES[kind]


def select(t, types):
    rows = []
    for w in load_registry(ROOT)['windows']:
        if w['target'] != 'node115' or not w.get('dependency') or t.ends.get(w['start']) != w['end'] or w['id'] in KEPT:
            continue
        found = claim(t.texts(w['start']), types, t.paths)
        if found:
            rows.append((hex(w['start']), hex(w['end']), w['id'], hashlib.sha256(t.body(w['start'])).hexdigest(),
                         *found[1:], w['component'], w['dependency'], types[found[0]]))
    return rows


def check(t, types, rows):
    now = {w['start']: w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115'}
    for r in rows:
        a = int(r['start_va'], 16)
        if not (t.ends[a] == int(r['end_va'], 16) and hashlib.sha256(t.body(a)).hexdigest() == r['target_body_sha256']):
            raise AssertionError(r)
        kind, text, file = claim(t.texts(a), types, t.paths)
        if not ((text, file, types[kind]) == (r['type_text'], r['source_file'], r['owner'])):
            raise AssertionError(r)
        w = now[a]  # the id can change when a later packet replaces the window
        if not (w['end'] == t.ends[a] and w['component'] == r['owner'] and not w.get('dependency')):
            raise AssertionError((r, w['id']))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    t, types = Target(), owners()
    if args.write:
        new = {r[0]: r for r in select(t, types)}
        if TABLE.is_file():
            new.update((r[0], r) for r in csv.reader(TABLE.read_text().splitlines()[1:], delimiter='\t'))
        TABLE.write_text(''.join('\t'.join(r) + '\n' for r in (FIELDS, *sorted(new.values(), key=lambda r: int(r[0], 16)))))
    with TABLE.open() as fh:
        rows = list(csv.DictReader(fh, delimiter='\t'))
    if not args.write:
        check(t, types, rows)
    count = collections.defaultdict(lambda: [0, 0])
    for r in rows:
        for key in ((r['source_file'], r['old_component'], r['owner']), ('all', '', '')):
            count[key][0] += 1
            count[key][1] += int(r['end_va'], 16) - int(r['start_va'], 16)
    for (file, old, new), (n, size) in sorted(count.items()):
        print(f'{file} {old} -> {new}: {n} windows, {size} bytes' if old else f'{file}: {n} windows, {size} bytes')


if __name__ == '__main__':
    main()
