#!/usr/bin/env python3
"""Data that transport functions of node #115 name and no data window held.

  verify.py [--check]        recheck records.json, compiled.bin and the shard against #115; no compiler
  verify.py --self-test      the same plus the corruption controls
  verify.py --rebuild [NAME ...]   compile the harnesses (all, or the named ones) and require the recorded items;
                             with ITEMS=DIR in the environment, write what each harness gives to DIR/<harness>.json
  verify.py --write DIR      collect those files into records.json and compiled.bin
  verify.py --register       add the shard and its evidence to research/data-windows.json (used by the landing script)
"""
import argparse
import copy
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import named  # noqa: E402
from owners import OWNERS  # noqa: E402

data, require, sha, ROOT = named.data, named.require, named.data.sha, named.ROOT
ID = 'node115-transport-named-data'
PACKET = 'research/work-items/RE-012-node115-transport-named-data'
SHARD, INDEX = 'research/data-windows/transport-named-data.json', 'research/data-windows.json'
KEEP = ('address', 'size', 'section', 'kind', 'window', 'field', 'operand', 'relocations', 'names', 'basis', 'tables',
        'parts', 'harness')


def _strict_object_pairs_225_0304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def build(name, image, scratch, donor):
    import harnesses
    make, starts, _ = harnesses.HARNESSES[name]
    home, out = Path(scratch) / f'{name}-home', Path(scratch) / name
    home.mkdir()
    out.mkdir()
    blobs = {p.read_bytes() for f in make(out, harnesses.environment(home)) for p in Path(f).rglob('*.o')
             if 'no-opt' not in p.name}
    shutil.rmtree(out)
    shutil.rmtree(home)
    made = named.placer.Build([b for b in sorted(blobs) if b[:4] == b'\x7fELF'], named.placer.library())
    if not starts:
        return named.locations(made)
    found, notes = named.items(image, made, starts, donor)
    lost = [f'{s:#x}' for s, at, _, why in notes if at is None]
    require(not lost, f'{name}: no compiled function has the code of {", ".join(lost)}')
    return {a: dict(i, harness=name) for a, i in found.items()}


def rebuild(names, image):
    import harnesses
    rows, blob = [], b''
    if (HERE / 'records.json').exists():
        rows, blob = json.loads((HERE / 'records.json').read_text()), (HERE / 'compiled.bin').read_bytes()
    if not names:
        names = harnesses.HARNESSES if os.environ.get('ITEMS') else {n for r in rows for n in r['harness']}
        names = [n for n in harnesses.HARNESSES if n in names and harnesses.HARNESSES[n][1]]
    donors, equal = {}, 0
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as scratch:
        for name in names:
            donor = harnesses.HARNESSES[name][2]
            if donor and donor not in donors:
                donors[donor] = build(donor, image, scratch, None)
            found = build(name, image, scratch, donors.get(donor))
            if os.environ.get('ITEMS'):
                (Path(os.environ['ITEMS']) / f'{name}.json').write_text(json.dumps(sorted(
                    found.values(), key=lambda i: i['address'])))
            for row in rows:
                at, slot = row['address'], 0
                for size, source in zip(row['parts'], row['harness']):
                    inside = at - row['address']
                    slots = [dict(r, offset=r['offset'] - inside) for r in row['relocations']
                             if inside <= r['offset'] < inside + size]
                    if source == name:
                        have, body = found.get(at), blob[row['offset'] + inside:row['offset'] + inside + size]
                        require(have and bytes.fromhex(have['body']) == body, f'{at:#x}: not given by {name}')
                        require(have['relocations'] == slots and have['basis'] == row['basis'][slot:slot + len(slots)],
                                f'{at:#x}: pointers from {name}')
                        equal += 1
                    slot += len(slots)
                    at += size
            print(f'{name}: {len(found)} equal items named by {len(harnesses.HARNESSES[name][1])} windows', flush=True)
    print(f'{equal} recorded sections rebuilt equal')


def collect(folder):
    """Every equal item that no other registered window covers, with adjacent pointer cells joined."""
    import harnesses
    best = {}

    def rank(i):
        return i['basis'].count('target'), -i['size']
    for name in harnesses.HARNESSES:
        path = Path(folder) / f'{name}.json'
        for item in json.loads(path.read_text()) if path.exists() else []:
            have = best.get(item['address'])
            if not have or rank(item) < rank(have):
                best[item['address']] = dict(item, harness=[item['harness']])
    taken, rows, blob, end = data.registered(ROOT, ID), [], b'', 0
    free = [i for a, i in sorted(best.items()) if not any(x < a + i['size'] and a < y for x, y in taken)]
    for item in named.join(free):
        if item['size'] == 8 * len(item['relocations']):
            print(f"not registered: {item['address']:#x} is pointers only")
            continue
        require(item['address'] >= end, f"{item['address']:#x}: overlaps the previous item")
        end, body = item['address'] + item['size'], bytes.fromhex(item['body'])
        text = body.rstrip(b'\0') if item['kind'] == 'bytes' else b''
        rows.append({**{k: item[k] for k in KEEP}, 'offset': len(blob), 'sha256': sha(body),
                     'text': ascii(text[:60].decode('latin-1')) if text else f"{item['size']} bytes"})
        blob += body
    (HERE / 'records.json').write_text(json.dumps(rows, indent=1) + '\n')
    (HERE / 'compiled.bin').write_bytes(blob)
    for r in rows:
        if r['address'] not in OWNERS:
            print('no owner:', hex(r['address']), r['size'], r['kind'], r['text'], r['names'], r['window'])


def shard_text(rows):
    out = []
    for i, r in enumerate(rows):
        component, dependency, reason = OWNERS[r['address']]
        row = {'id': f"{ID}-{r['address']:x}", 'target': 'node115', 'component': component,
               'label': f"{reason}; named by {r['window']}+{r['field']:#x}: {r['text']}", 'section': r['section'],
               'address': r['address'], 'size': r['size'], 'target_body_sha256': r['sha256'],
               'source': {'path': f'{PACKET}/compiled.bin', 'encoding': 'binary', 'offset': r['offset'],
                          'length': r['size'], 'body_sha256': r['sha256']},
               'source_kind': 'rustc 1.95.0 object data; jump table entries computed at #115 addresses',
               'boundary_basis': 'Complete compiled symbol, constant, string or input section, named by a PC32 field of a '
                                 'function whose code equals #115',
               'evidence': f'{PACKET}/records.json',
               'relocations': {'path': f'{PACKET}/records.json', 'pointer': [i, 'relocations']}
               if r['relocations'] else None}
        if dependency:
            row['dependency'] = dependency
        out.append(row)
    return json.dumps({'schema_version': 1, 'windows': [], 'data_windows': out}, indent=1) + '\n'


def verdict(image, row, body, code):
    """data.py's verdict; and what a pointer names is the start of a registered function or data found equal."""
    data.verdict(image, row, body)
    require(sum(row['parts']) == row['size'] and len(row['parts']) == len(row['harness']), 'parts')
    require(len(row['basis']) == len(row['relocations']), 'one basis per pointer')
    for slot, basis in zip(row['relocations'], row['basis']):
        where = f"{row['address'] + slot['offset']:#x}"
        if slot['addend'] in image.target.fdes:
            require(slot['addend'] in code, f'{where}: names an unregistered function')
        else:
            require(basis == 'compiled' and image.section(slot['addend']) is not None, f'{where}: names no known data')


def check(image, self_test):
    import byte_progress
    rows, blob = json.loads((HERE / 'records.json').read_text()), (HERE / 'compiled.bin').read_bytes()
    code = {w['start'] for w in byte_progress.load_registry(ROOT)['windows'] if w['target'] == 'node115'}
    require(sum(r['size'] for r in rows) == len(blob), 'compiled.bin length')
    for row in rows:
        body = blob[row['offset']:row['offset'] + row['size']]
        require(sha(body) == row['sha256'], f"{row['address']:#x}: digest")
        verdict(image, row, body, code)
    if (ROOT / SHARD).exists():
        require((ROOT / SHARD).read_text() == shard_text(rows), 'the shard is not records.json')
    count = {}
    for r in rows:
        n, b = count.get(r['section'], (0, 0))
        count[r['section']] = n + 1, b + r['size']
    slots = [b for r in rows for b in r['basis']]
    print(f'{len(rows)} data windows, {len(blob)} bytes, equal #115: ' +
          ', '.join(f'{k} {n} ({b} bytes)' for k, (n, b) in sorted(count.items())))
    print(f"{len(slots)} pointers equal .rela.dyn: {slots.count('compiled')} name what the compiled pointer names, "
          f"{slots.count('target')} are read from #115 and name a registered function")
    if not self_test:
        return
    data.controls(image, rows, blob)
    row = next(r for r in rows if r['relocations'] and r['relocations'][0]['addend'] in image.target.fdes)
    body = blob[row['offset']:row['offset'] + row['size']]
    for name, damage, known in (
            ('unregistered function', lambda r: None, code - {row['relocations'][0]['addend']}),
            ('basis missing', lambda r: r['basis'].pop(), code), ('parts', lambda r: r['parts'].append(8), code)):
        bad = copy.deepcopy(row)
        damage(bad)
        try:
            verdict(image, bad, body, known)
        except ValueError as error:
            print(f'control rejected: {name} ({error})')
        else:
            raise SystemExit(f'control accepted: {name}')


def register():
    rows = json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_225_0304)
    taken = data.registered(ROOT, ID)
    for row in rows:
        a, b = row['address'], row['address'] + row['size']
        require(not any(x < b and a < y for x, y in taken), f'{a:#x} is registered meanwhile')
    index = json.loads((ROOT / INDEX).read_text())
    (ROOT / SHARD).write_text(shard_text(rows))
    for name in ('compiled.bin', 'records.json'):
        index['evidence_sha256'][f'{PACKET}/{name}'] = sha((ROOT / PACKET / name).read_bytes())
    if SHARD not in index['shards']:
        index['shards'].append(SHARD)
    (ROOT / INDEX).write_text(json.dumps(index, indent=2) + '\n')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--check', action='store_true')
    ap.add_argument('--self-test', action='store_true')
    ap.add_argument('--rebuild', nargs='*')
    ap.add_argument('--write')
    ap.add_argument('--register', action='store_true')
    args = ap.parse_args()
    if args.register:
        return register()
    image = data.Image()
    if args.rebuild is not None:
        rebuild(args.rebuild, image)
    if args.write:
        collect(args.write)
    if args.rebuild is None or not os.environ.get('ITEMS'):
        check(image, args.self_test)


if __name__ == '__main__':
    main()
