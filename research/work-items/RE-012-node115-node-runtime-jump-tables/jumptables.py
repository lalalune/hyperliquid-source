#!/usr/bin/env python3
"""Compare the jump tables of node-runtime RE-008 alt-state-type windows with the compiled objects.

For every registered node-runtime window of RE-008-alt-state-type-decoders, find its body (by body_sha256) in the
post-ThinLTO objects of its build, take every relocation field that points into a .rodata section that itself has
relocations (a jump table), and read the compiled cells: (offset in table, arm offset from function start).
The node table address is read from the node operand (P + 4 + rel32). A table is equal when every node cell
int32[T + offset] + T equals window start + compiled arm offset.

  jumptables.py BUILD=DEPS_DIR ...      e.g. misc-alerts=work/b/misc-alerts/x86_64-unknown-linux-gnu/release/deps

Second mode, for windows outside RE-008 (their compiled body hash is not recorded in one census):
  jumptables.py --window=START:OBJECT_DIR ...   e.g. --window=0x40fb430:work/b/ejsr
Every function of every *.o below OBJECT_DIR whose length equals the registered window and whose bytes equal the node
bytes outside its relocation fields (4 bytes each, plus the 3 bytes before a GOT or TLS field the linker may relax)
is the compiled body. Exactly one distinct body must qualify. With --json the run merges into tables-windows.json:
tables of windows not named in the run are kept.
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


RELAXED = {9, 19, 20, 22, 41, 42}  # GOTPCREL(X), TLSGD, TLSLD, GOTTPOFF: the linker may rewrite the 3 bytes before


def registered(start):
    for path in sorted(glob.glob(str(ROOT / 'research/byte-windows/*.json'))):
        for w in json.loads(Path(path).read_text(encoding="utf-8")).get('windows', []):
            if w.get('target') == 'node115' and w['start'] == start:
                return w
    raise SystemExit('no registered window at ' + hex(start))


def window_mode(node, specs):
    result = []
    for spec in specs:
        start, folder = spec.split('=', 1)[1].split(':', 1)
        start = int(start, 16)
        w = registered(start)
        size = w['end'] - w['start']
        want = bytes(node.data[node_offset(node, start):node_offset(node, start) + size])
        found = {}
        for path in sorted(glob.glob(folder + '/**/*.o', recursive=True)):
            if 'no-opt' in path:
                continue
            for name, (_, _, body, rows) in extract.functions(path).items():
                if len(body) != size:
                    continue
                mask = set()
                for a, kind, _, _ in rows:
                    mask.update(range(a - 3 if kind in RELAXED else a, a + 4))
                if all(body[i] == want[i] for i in range(size) if i not in mask):
                    found.setdefault(hashlib.sha256(body).hexdigest(), (path, name))
        if len(found) != 1:
            result.append({'window': hex(start), 'error': 'compiled bodies found: %d' % len(found)})
            continue
        path, name = next(iter(found.values()))
        result.extend(compare(node, start, 'window-mode', path, name))
    return result


def node_offset(node, va):
    for base, off, size in node.loads:
        if base <= va < base + size:
            return off + va - base
    raise ValueError(hex(va))


def compare(node, start, build, path, name):
    seen = {}
    for t in tables_of(path, name):
        p = start + t['field']
        table = p + 4 + node.i32(p)
        if table in seen:
            seen[table]['fields'].append(t['field'])
            continue
        bad = [o for o, arm in t['cells'] if node.i32(table + o) + table != start + arm]
        seen[table] = {'window': hex(start), 'build': build, 'symbol': name, 'fields': [t['field']],
                       'table': hex(table), 'cells': len(t['cells']),
                       'end': hex(table + 4 + max(o for o, _ in t['cells'])),
                       'differing_cells': [o for o in bad], 'verdict': 'equal' if not bad else 'differs'}
    return [seen[k] for k in sorted(seen)]


def main(argv):
    flags = [x for x in argv if x.startswith('--') and not x.startswith('--window=')]
    specs = [x for x in argv if x.startswith('--window=')]
    builds = dict(x.split('=', 1) for x in argv if not x.startswith('--'))
    node = Image(NODE.read_bytes())
    census = json.loads(CENSUS.read_text(encoding="utf-8"))
    result = window_mode(node, specs)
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
        result.extend(compare(node, w['start'], w['build'], path, name))
    merged = HERE / 'tables-windows.json'
    if specs and '--json' in flags and merged.exists():
        # Window mode adds to the committed file: tables of windows not named in this run are kept as they are.
        now = {r['window'] for r in result}
        kept = [t for t in json.loads(merged.read_text(encoding="utf-8"))['tables'] if t['window'] not in now]
        print('kept from tables-windows.json', len(kept), 'tables of', len({t['window'] for t in kept}), 'windows')
        result = kept + result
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
    for line in inventory.read_text(encoding="utf-8").splitlines()[1:]:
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
        (HERE / ('tables-windows.json' if specs else 'tables.json')).write_text(json.dumps({'tables': result, 'equal_bytes': len(covered), 'objects': objects}, indent=1) + chr(10), encoding="utf-8")
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
