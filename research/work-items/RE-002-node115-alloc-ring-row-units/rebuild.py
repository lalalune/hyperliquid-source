"""Build one probe crate per row type and compare its ring-to-vector conversion with node #115.

Static only: the probes are compiled, never run, and the node is read as bytes.
  --build DIR   compile every listed layout into DIR and compare those functions
  --controls DIR  compile the first layout with other codegen unit counts and report which results equal the node
  --write       refresh records.json and bodies.bin from that build
Without --build the stored bodies are compared with the target again.

DESTINATIONS maps the ending of a source symbol to the only #115 function it may reach.
Those names come from earlier registered windows.
"""
from concurrent.futures import ThreadPoolExecutor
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


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


rows = load('l1map_rows_rebuild', HERE.parent/'RE-001-node115-alt-l1map-rows/rebuild.py')
insert = rows.insert
FLAGS = ['--edition=2024', '-Copt-level=3', '-Coverflow-checks=yes', '-Awarnings', '-Csymbol-mangling-version=v0',
         '-Clto=thin', '--crate-name=p', '--emit=obj', '--target=x86_64-unknown-linux-gnu']
PATTERNS = {'ring': r'spec_from_iter.*SpecFromIter.*vec_deque9into_iter8IntoIter.*9from_iter',
            'tree': r'SpecFromIterNested.*btree3map8IntoIter.*9from_iter',
            'tree_drop': r'5btree3map.*8IntoIter.*4drop4Drop4drop',
            'vec_drop': r'3vec9into_iter.*8IntoIter.*4drop4Drop4drop',
            'vec_elem_drop': r'5alloc3vecINtB5_3Vec.*4drop4Drop4drop'}
DESTINATIONS = {'7raw_vec12handle_error': 0x141e264, 'malloc': 0x6355830, 'sdallocx': 0x635de30,
                '16panic_in_cleanup': 0x1680cab}


def build(directory, layouts):
    def one(layout):
        out = directory/layout['name']
        out.mkdir(parents=True, exist_ok=True)
        source = (HERE/layout.get('probe', 'probe.rs')).read_text(encoding="utf-8").replace('= KEY;', f"= {layout['key']};")
        source = source.replace('= VAL;', f"= {layout['value']};")
        source = source.replace('L1_MAP', str(ROOT/'src/node115-base/src/l1_map.rs'))
        (out/'p.rs').write_text(source, encoding="utf-8")
        subprocess.run(['rustc', '+1.95.0', *FLAGS, f"-Ccodegen-units={layout['units']}", '--out-dir', out, out/'p.rs'],
                       check=True)
    with ThreadPoolExecutor(int(os.environ.get('CARGO_BUILD_JOBS', 2))) as pool:
        list(pool.map(one, layouts))


def portable(symbol):
    return re.sub(r'\.llvm\.\d+', '', re.sub(r'Cs[0-9A-Za-z]+_(?=1p)', '', symbol))


def converted(directory, pattern="ring"):
    """The ring-to-vector functions of one crate as (symbol, code, relocations, exception table)."""
    found = []
    for path in sorted(directory.glob('*.o')):
        obj = insert.Object(path)
        for name, kind, section, value, size in obj.symbols:
            if kind != 2 or not section or size < 100 or not re.search(PATTERNS[pattern], name):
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


def compare(target, start, code, links, table):
    """Equal outside relocation fields, equal exception table, and every operand where its symbol allows it."""
    body, operands = rows.compare(target, start, code, links, table)
    for link, operand in zip(links, operands):
        for ending, address in DESTINATIONS.items():
            if link['symbol'].endswith(ending) and operand.get('destination') != hex(address):
                raise ValueError((hex(start), link, operand))
    return body, operands


def run(directory=None):
    target = insert.Target()
    layouts = json.loads((HERE/'layouts.json').read_text(encoding="utf-8"))
    if directory:
        build(directory, layouts)
        sources = {x['name']: converted(directory/x['name'], x.get('pattern', 'ring')) for x in layouts}
    else:
        stored, old = (HERE/'bodies.bin').read_bytes(), json.loads((HERE/'records.json').read_text(encoding="utf-8"))
        sources = {}
        for f in old['functions']:
            code = stored[f['source_offset']:f['source_offset']+f['length']]
            sources.setdefault(f['layout'], []).append(
                (f['symbol'], code, f['relocations'], bytes.fromhex(f['exception_table'])))
    functions, records, blob = [], [], b''
    for layout in layouts:
        for start in (int(x, 16) for x in layout['windows']):
            length = target.fdes[start]['end']-start
            chosen = [s for s in sources[layout['name']] if len(s[1]) == length]
            if len(chosen) != 1:
                raise ValueError((layout['name'], hex(start), len(chosen)))
            symbol, code, links, table = chosen[0]
            at = next((i for i, f in enumerate(functions) if (f['layout'], f['symbol']) == (layout['name'], symbol)), None)
            if at is None:
                at = len(functions)
                functions.append(dict(layout=layout['name'], key=layout['key'], value=layout['value'],
                                      units=layout['units'], symbol=symbol, length=len(code), source_offset=len(blob),
                                      exception_table=table.hex(), relocations=links))
                blob += code
            body, operands = compare(target, start, code, links, table)
            records.append(dict(start=start, end=start+len(body), function=at,
                                source_offset=functions[at]['source_offset'],
                                target_body_sha256=sha256(body).hexdigest(), source_body_sha256=sha256(code).hexdigest(),
                                relocations=[dict(offset=r['offset'], kind=r['kind'], width=4, addend=r['addend'])
                                             for r in links],
                                operands=operands))
    records.sort(key=lambda r: r['start'])
    totals = dict(functions=len(functions), windows=len(records), bytes=sum(r['end']-r['start'] for r in records),
                  relocation_fields=sum(len(r['relocations']) for r in records))
    return dict(work_item=HERE.name, target='node115', target_sha256=insert.SHA, compiler='rustc 1.95.0',
                totals=totals, functions=functions, records=records), blob


def controls(directory):
    """The same source with other unit counts. Reported, not asserted: only the listed count is claimed."""
    target, layouts = insert.Target(), json.loads((HERE/'layouts.json').read_text(encoding="utf-8"))
    first = layouts[0]
    held = next(x for x in layouts if '0x3db2f90' in x['windows'])
    trials = [dict(first, name=f'units{n}', units=n) for n in (1, 2, 3, 4, 6, 8, 16)]
    trials += [dict(held, name=f'held{n}', units=n) for n in (2, 3, 4, 6, 8, 16)]
    loop = next(x for x in layouts if '0x3da7670' in x['windows'])
    trials += [dict(loop, name=f'loop{n}', units=n) for n in (1, 2, 3, 4, 8, 16)]
    build(directory, trials)
    for trial in trials:
        source = {'held': held, 'loop': loop}.get(trial['name'][:4], first)
        start = 0x3db2f90 if source is held else int(source['windows'][0], 16)
        verdicts = []
        for symbol, code, links, table in converted(directory/trial['name'], source.get('pattern', 'ring')):
            try:
                compare(target, start, code, links, table)
                verdicts.append((len(code), 'equal'))
            except ValueError:
                verdicts.append((len(code), 'different'))
        print(json.dumps(dict(layout=source['name'], window=hex(start), units=trial['units'], functions=verdicts)))


def main():
    if '--controls' in sys.argv:
        return controls(Path(sys.argv[sys.argv.index('--controls')+1]).resolve())
    directory = Path(sys.argv[sys.argv.index('--build')+1]).resolve() if '--build' in sys.argv else None
    report, blob = run(directory)
    text = json.dumps(report, indent=1)+'\n'
    if '--write' in sys.argv and directory:
        (HERE/'records.json').write_text(text, encoding="utf-8")
        (HERE/'bodies.bin').write_bytes(blob)
    elif text != (HERE/'records.json').read_text(encoding="utf-8") or blob != (HERE/'bodies.bin').read_bytes():
        raise ValueError('The packet is stale')
    print(json.dumps(report['totals']))


if __name__ == '__main__':
    main()
