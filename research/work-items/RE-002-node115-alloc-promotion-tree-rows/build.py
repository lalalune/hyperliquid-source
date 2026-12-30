'''Compare Vec<(K,V)>::from_iter(btree_map::IntoIter<K,V>) bodies of the map-promotion build with node #115.

Static only: nothing compiled here is run, and the node is read as bytes.
  --build DIR  build the helper rlibs and the promotion driver of RE-001-node115-foundation-map-promotion
               into DIR, pick the bodies that equal WINDOWS and compare them
  --write      with --build, refresh records.json and bodies.bin
Without --build the stored bodies are compared with the target again.

The helper Cargo.lock on main predates later node115-base dependencies, so cargo runs with --offline
but without --locked; the lock file is restored byte for byte afterwards.
'''
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PROMOTION = HERE.parent/'RE-001-node115-foundation-map-promotion'
HELPERS = HERE.parent/'RE-001-node115-foundation-map-helpers'
WINDOWS = [0x3db7410, 0x3dba770, 0x3dc1f20]
NAME = re.compile('alloc[.][.]vec[.][.]spec_from_iter[.][.]SpecFromIter.*9from_iter')
HASH = re.compile('17h' + '[0-9a-f]' * 16 + 'E')
NL = chr(10)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ring = load('ring_row_units', HERE.parent/'RE-002-node115-alloc-ring-row-units/rebuild.py')
insert = ring.insert


def portable(symbol):
    return HASH.sub('E', symbol.split('.llvm.')[0])


def build(directory):
    lock = HELPERS/'Cargo.lock'
    saved = lock.read_bytes()
    env = dict(os.environ, CARGO_TARGET_DIR=str(directory/'helpers'), CARGO_INCREMENTAL='0')
    try:
        subprocess.run(['cargo', '+1.95.0', 'rustc', '-j', os.environ.get('CARGO_BUILD_JOBS', '2'), '--bin', 'map-probe',
                        '--manifest-path', str(HELPERS/'Cargo.toml'), '--release', '--offline', '--',
                        '--emit=obj,link', '-C', 'save-temps'], env=env, cwd=ROOT, check=True)
    finally:
        lock.write_bytes(saved)
    subprocess.run(['bash', str(PROMOTION/'build.sh'), str(directory/'helpers/release/deps'), str(directory/'out')],
                   cwd=ROOT, check=True)


def candidates(directory):
    '''Every out-of-line Vec::from_iter of the driver as (symbol, code, relocations, exception table).'''
    found = []
    for path in sorted((directory/'out').glob('driver*.o')):
        obj = insert.Object(path)
        for name, kind, section, value, size in obj.symbols:
            if kind != 2 or not section or size < 100 or not NAME.search(name):
                continue
            code = bytearray(obj.content(section)[value:value+size])
            links = []
            for at, sort, addend, symbol in obj.relocations(section):
                if value <= at < value+size:
                    code[at-value:at-value+4] = bytes(4)
                    links.append(dict(offset=at-value, kind=sort, addend=addend, symbol=portable(symbol)))
            table = next((i for i, n in enumerate(obj.names) if n == '.gcc_except_table.'+name), None)
            found.append((portable(name), bytes(code), links, obj.content(table) if table else b''))
    return found


def run(directory=None):
    target = insert.Target()
    if directory:
        build(directory)
        pool = candidates(directory)
    else:
        stored, old = (HERE/'bodies.bin').read_bytes(), json.loads((HERE/'records.json').read_text(encoding="utf-8"))
        pool = [(f['symbol'], stored[f['source_offset']:f['source_offset']+f['length']], f['relocations'],
                 bytes.fromhex(f['exception_table'])) for f in old['functions']]
    functions, records, blob = [], [], b''
    for start in WINDOWS:
        length = target.fdes[start]['end']-start
        chosen = []
        for symbol, code, links, table in pool:
            if len(code) != length:
                continue
            try:
                chosen.append((symbol, code, links, table, ring.compare(target, start, code, links, table)))
            except ValueError:
                pass
        if len(set(c[1] for c in chosen)) != 1:
            raise ValueError((hex(start), len(chosen)))
        symbol, code, links, table, (body, operands) = chosen[0]
        functions.append(dict(symbol=symbol, length=len(code), source_offset=len(blob), exception_table=table.hex(),
                              relocations=links))
        blob += code
        records.append(dict(start=start, end=start+len(body), function=len(functions)-1,
                            source_offset=functions[-1]['source_offset'], target_body_sha256=sha256(body).hexdigest(),
                            source_body_sha256=sha256(code).hexdigest(),
                            relocations=[dict(offset=r['offset'], kind=r['kind'], width=4, addend=r['addend'])
                                         for r in links],
                            operands=operands))
    totals = dict(functions=len(functions), windows=len(records), bytes=sum(r['end']-r['start'] for r in records),
                  relocation_fields=sum(len(r['relocations']) for r in records))
    return dict(work_item=HERE.name, target='node115', target_sha256=insert.SHA, compiler='rustc 1.95.0',
                recipe='RE-001-node115-foundation-map-promotion/build.sh', totals=totals, functions=functions,
                records=records), blob


def main():
    directory = Path(sys.argv[sys.argv.index('--build')+1]).resolve() if '--build' in sys.argv else None
    report, blob = run(directory)
    text = json.dumps(report, indent=1)+NL
    if '--write' in sys.argv and directory:
        (HERE/'records.json').write_text(text, encoding="utf-8")
        (HERE/'bodies.bin').write_bytes(blob)
    elif text != (HERE/'records.json').read_text(encoding="utf-8") or blob != (HERE/'bodies.bin').read_bytes():
        raise ValueError('The packet is stale')
    print(json.dumps(report['totals']))


if __name__ == '__main__':
    main()
