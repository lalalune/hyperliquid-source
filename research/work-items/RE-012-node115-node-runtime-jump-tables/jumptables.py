#!/usr/bin/env python3
"""Compare the jump tables of node-runtime RE-008 alt-state-type windows with the compiled objects.

For every registered node-runtime window of RE-008-alt-state-type-decoders, find its body (by body_sha256) in the
post-ThinLTO objects of its build, take every relocation field that points into a .rodata section that itself has
relocations (a jump table), and read the compiled cells: (offset in table, arm offset from function start).
The node table address is read from the node operand (P + 4 + rel32). A table is equal when every node cell
int32[T + offset] + T equals window start + compiled arm offset.

  jumptables.py BUILD=DEPS_DIR ...      e.g. misc-alerts=work/b/misc-alerts/x86_64-unknown-linux-gnu/release/deps
"""
import glob
import hashlib
import importlib.util
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / 'artifacts/node/115/hl-node'
CENSUS = ROOT / 'research/work-items/RE-008-alt-state-type-decoders/census.json'
spec = importlib.util.spec_from_file_location('re007_extract', ROOT / 'research/work-items/RE-007-alt-serde-visitor-links/extract.py')
extract = importlib.util.module_from_spec(spec)
spec.loader.exec_module(extract)
ME = 'node-runtime'


class Image:
    """Node bytes read by virtual address through the PT_LOAD program headers."""
    def __init__(self, data):
        self.data = data
        phoff, = struct.unpack_from('<Q', data, 0x20)
        phentsize, phnum = struct.unpack_from('<HH', data, 0x36)
        self.loads = []
        for i in range(phnum):
            kind, _, off, va, _, filesz, _, _ = struct.unpack_from('<IIQQQQQQ', data, phoff + i * phentsize)
            if kind == 1:
                self.loads.append((va, off, filesz))

    def i32(self, va):
        for base, off, size in self.loads:
            if base <= va and va + 4 <= base + size:
                return struct.unpack_from('<i', self.data, off + va - base)[0]
        raise ValueError(hex(va))


def tables_of(path, name):
    obj = extract.parse(path)
    index, base, body, rows = extract.functions(path)[name]
    out = []
    for a, kind, s, add in rows:
        _, _, i, v, _ = obj['symbols'][s]
        if i <= 0 or not obj['names'][i].startswith('.rodata') or i not in obj['relocations']:
            continue
        at = v + add + 4
        cells = []
        for r, _, s2, add2 in sorted(obj['relocations'][i]):
            if r < at:
                continue
            _, _, i2, v2, _ = obj['symbols'][s2]
            if i2 != index:
                break
            cells.append((r - at, v2 + add2 - (r - at) - base))
        out.append({'field': a, 'section': obj['names'][i].split('.llvm.')[0], 'cells': cells})
    return out


def main(argv):
    flags = [x for x in argv if x.startswith('--')]
    builds = dict(x.split('=', 1) for x in argv if not x.startswith('--'))
    node = Image(NODE.read_bytes())
    census = json.loads(CENSUS.read_text())
    result = []
    for w in census['windows']:
        if w['component'] != ME or w.get('dependency') or w['build'] not in builds:
            continue
        if not w['operands'].get('jump-table'):
            continue
        found = []
        for path in sorted(glob.glob(builds[w['build']] + '/*.o')):
            for name, (_, _, body, _) in extract.functions(path).items():
                if hashlib.sha256(body).hexdigest() == w['body_sha256']:
                    found.append((path, name))
        if not found:
            result.append({'window': hex(w['start']), 'error': 'body not found'})
            continue
        path, name = found[0]
        seen = {}
        for t in tables_of(path, name):
            p = w['start'] + t['field']
            table = p + 4 + node.i32(p)
            if table in seen:
                seen[table]['fields'].append(t['field'])
                continue
            bad = [o for o, arm in t['cells'] if node.i32(table + o) + table != w['start'] + arm]
            seen[table] = {'window': hex(w['start']), 'build': w['build'], 'symbol': name, 'fields': [t['field']],
                           'table': hex(table), 'cells': len(t['cells']),
                           'end': hex(table + 4 + max(o for o, _ in t['cells'])),
                           'differing_cells': [o for o in bad], 'verdict': 'equal' if not bad else 'differs'}
        result.extend(seen[k] for k in sorted(seen))
    covered = set()
    for r in result:
        if r.get('verdict') == 'equal':
            covered.update(range(int(r['table'], 16), int(r['end'], 16)))
    for r in result:
        if 'error' in r:
            print(r['window'], r['error'])
            continue
        print(r['window'], r['table'], r['end'], 'cells', r['cells'], 'fields', len(r['fields']), r['verdict'],
              'differing', r['differing_cells'][:8])
    print('tables', len(result), 'equal', sum(r.get('verdict') == 'equal' for r in result),
          'distinct bytes in equal tables', len(covered))
    inventory = ROOT / 'research/work-items/RE-012-node115-node-runtime-data-inventory/data-inventory.tsv'
    objects = []
    for line in inventory.read_text().splitlines()[1:]:
        c = line.split(chr(9))
        a, n = int(c[0], 16), int(c[1])
        if c[3] == 'jump table' and any(x in covered for x in range(a, a + n)):
            whole = all(x in covered for x in range(a, a + n))
            objects.append({'address': c[0], 'size': n, 'scope': c[7], 'build_equal_before': 0 if c[6] == 'jump-table packet build' else int(c[4]),
                            'covered': 'whole' if whole else 'part'})
            print('object', c[0], n, c[7], 'equal before', objects[-1]['build_equal_before'], 'covered', objects[-1]['covered'])
    print('data-inventory jump-table objects wholly covered', sum(o['covered'] == 'whole' for o in objects),
          'bytes', sum(o['size'] for o in objects if o['covered'] == 'whole'),
          'of which open before', sum(o['size'] - o['build_equal_before'] for o in objects if o['covered'] == 'whole'))
    if '--json' in flags:
        (HERE / 'tables.json').write_text(json.dumps({'tables': result, 'equal_bytes': len(covered), 'objects': objects}, indent=1) + chr(10))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
