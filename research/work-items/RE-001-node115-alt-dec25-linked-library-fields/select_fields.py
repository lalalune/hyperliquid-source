#!/usr/bin/env python3
"""Select the windows and named fields of this packet from one registry commit, and write candidates.json.

  select_fields.py [REVISION]    default: the registry_revision of records.json

Registry rows, records and compiled bodies come from Git objects of that commit, so later registry changes do not
matter. The operands of a selected window are not read from the node. Then `verify.py --write` places the fields.
"""
import collections
import functools
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import verify as V  # noqa: E402  (adds tools/ and the copy search to the path)
import search as lib  # noqa: E402

WAVE7 = 'research/work-items/RE-001-i3906-foundation-relocations-wave7/comparison.json'
SYMBOL = re.compile(r'_R[A-Za-z0-9_.]{12,}|_ZN[\w.$]+E|_rjem_[a-z]+')


class Commit:
    def __init__(self, revision):
        self.revision = subprocess.check_output(['git', 'rev-parse', revision + '^{commit}'], cwd=V.ROOT, text=True).strip()
        self.pipe = subprocess.Popen(['git', 'cat-file', '--batch'], cwd=V.ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.raw = functools.lru_cache(400)(self.read)
        self.json = functools.lru_cache(60)(lambda path: json.loads(self.raw(path)))

    def read(self, path):
        self.pipe.stdin.write(('%s:%s\n' % (self.revision, path)).encode())
        self.pipe.stdin.flush()
        head = self.pipe.stdout.readline().split()
        if len(head) < 3:
            raise KeyError(path)
        data = self.pipe.stdout.read(int(head[2]))
        self.pipe.stdout.read(1)
        return data

    def rows(self):
        index = self.json('research/byte-windows.json')
        return index['windows'] + [w for s in index['shards'] for w in json.loads(self.read(s))['windows']]

    def relocations(self, row):
        ref = row.get('relocations')
        if not isinstance(ref, dict):
            return []
        value = self.json(ref['path'])
        for key in ref['pointer']:
            value = value[key]
        return [value] if isinstance(value, dict) else value

    def body(self, row):
        source, size = row['source'], row['end'] - row['start']
        data = self.raw(source['path'])
        data = bytes.fromhex(data.decode()) if source['encoding'] == 'hex' else data
        body = data[source.get('offset', 0):][:source.get('length', size)]
        V.need(hashlib.sha256(body).hexdigest() == source['body_sha256'], row['id'])
        return body


def operand_ends(code, body):
    """Operand offset -> end of its instruction, decoded from the compiled body."""
    out = {}
    for i in code.disasm(body, 0):
        if i.disp_size == 4:
            out[i.address + i.disp_offset] = i.address + i.size
        elif i.bytes[0] in (0xe8, 0xe9):
            out[i.address + 1] = i.address + 5
    return out


def names(commit, row, skipped):
    """Symbol of each relocation, from the row or from an earlier record of the same window."""
    out = {}
    while isinstance(row, dict):
        try:
            for r in commit.relocations(row):
                if isinstance(r.get('symbol'), str) and r['symbol']:
                    out.setdefault(r['offset'], re.sub(r'#\d+$', '', r['symbol']))
        except (KeyError, IndexError, TypeError):
            skipped['record of an earlier candidate not readable'] += 1
        row = row.get('prior_candidate')
    return out


def main():
    revision = sys.argv[1] if sys.argv[1:] else json.loads((HERE / 'records.json').read_text())['registry_revision']
    commit, meta, image = Commit(revision), V.Metadata(V.ROOT / 'artifacts/node/115/hl-node'), lib.Image()
    result = {w['id']: w for w in commit.json('research/catalogue/byte-coverage.json')['windows']}
    rows = [r for r in commit.rows() if r.get('target') == 'node115' and r['id'] in result]
    pending = {r['id'] for r in commit.json(WAVE7)['records']}
    windows = collections.defaultdict(list)  # library windows whose label ends with their own symbol
    for r in rows:
        kind = r.get('dependency') or ''
        last = (r['label'].split() or [''])[-1]
        if (kind.startswith('rust-') or kind == 'native-libraries') and SYMBOL.fullmatch(last):
            windows[last].append(r)
    known_imports = set(meta.imports) | set(meta.stubs)
    code = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    code.detail = True
    sites, skipped = [], collections.Counter()
    for r in rows:
        known = result[r['id']]
        if known['component'] != 'foundation' or known['raw_equal'] or not known['relocation_qualified'] or r['id'] in pending:
            continue
        found = commit.relocations(r)
        symbols = names(commit, r, skipped) if found else {}
        wanted = [x for x in found if symbols.get(x['offset']) in known_imports or symbols.get(x['offset']) in windows]
        if not wanted:
            continue
        body, named = commit.body(r), []
        if len(body) != r['end'] - r['start']:
            skipped['length'] += 1
            continue
        ends = operand_ends(code, body)
        for x in wanted:
            offset, kind, symbol = x['offset'], x.get('kind', x.get('type')), symbols[x['offset']]
            if 'relaxation' in x or x.get('width', 4) != 4 or kind not in (V.CALL, *V.GOT) or symbol in meta.imports and symbol not in meta.stubs and kind == V.CALL:
                skipped['field form'] += 1
            elif ends.get(offset) != offset - x['addend']:
                skipped['addend is not the distance to the end of the instruction'] += 1
            else:
                named.append([offset, kind, symbol])
        if named:
            keys = ('offset', 'width', 'kind', 'type', 'addend', 'relaxation')
            sites.append({'id': r['id'], 'start': r['start'], 'end': r['end'], 'source': r['source'],
                          'relocations': [{k: x[k] for k in keys if k in x} for x in found], 'named': named})
    sizes, libraries = collections.defaultdict(list), {}
    for start, end in image.frames.items():
        sizes[end - start].append(start)
    for symbol in sorted({f[2] for s in sites for f in s['named']} - known_imports):
        starts = {w['start'] for w in windows[symbol]}
        w = windows[symbol][0]
        shape = image.refs(w['start'])[0]
        if len(starts) != 1 or image.frames.get(w['start']) != w['end'] or not result[w['id']]['relocation_qualified']:
            skipped['library symbol without one matched window'] += 1
        elif [s for s in sizes[w['end'] - w['start']] if image.refs(s)[0] == shape] != [w['start']]:
            skipped['library body occurs more than once'] += 1
        else:
            libraries[symbol] = {k: w[k] for k in ('start', 'end', 'id', 'target_body_sha256')}
    for s in sites:
        kept = []
        for field in s['named']:
            try:
                meta.destination(field[1], field[2], libraries)
                kept.append(field)
            except V.Failed:
                skipped['no single destination'] += 1
        s['named'] = kept
    sites = sorted((s for s in sites if s['named']), key=lambda s: s['start'])
    (HERE / 'candidates.json').write_text(json.dumps(
        {'target_sha256': lib.SHA, 'registry_revision': commit.revision, 'libraries': libraries, 'sites': sites}, sort_keys=True))
    print(len(sites), 'windows', sum(len(s['named']) for s in sites), 'named fields', len(libraries), 'library functions')
    for reason, number in sorted(skipped.items()):
        print('left out: %s (%d)' % (reason, number))


if __name__ == '__main__':
    main()
