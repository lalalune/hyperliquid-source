#!/usr/bin/env python3
"""Compare functions of the hyper, h2 and axum stack, built with the crate versions of node #115, with the node.

Static only: the harness is compiled, never run, and the node is read as bytes.

rebuild.py                    replay the stored bodies against the node and check records.json
rebuild.py --build DIR        compile the harness once per name in packet.json `builds` (DIR must be new; needs the crates.io cache)
rebuild.py --write DIR [DIR2] select equal functions from --build output; DIR2 must give the same result
rebuild.py --builds DIR       print for every recorded window which builds contain an equal function
rebuild.py --register         write the windows into the registry shard

A window needs: a complete .eh_frame FDE, equal bytes outside relocation fields, an equal exception table, equal
constants and panic locations, equal jump tables, and one destination for each source symbol inside a function.
"""
from collections import defaultdict
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
ITEMS = HERE.parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


insert = load('l1map_insert_rebuild', ITEMS/'RE-001-node115-alt-l1map-insert/rebuild.py')
CONFIG = json.loads((HERE/'packet.json').read_text(encoding="utf-8"))
UNITS = CONFIG['builds']  # axum server feature set, codegen units of the driver crate, codegen units of the library crate
PATCHES = ('RE-002-i3929-p01-hyper-fork-client/harness/hyper-fork.patch', 'RE-002-i3929-p01-hyper-fork-near/field-order.patch')
MINIMUM = 100
CALLS, GOT, TLS = (4,), (9, 41, 42), (22, 23)
HARNESS = re.compile(r'(?<![a-z0-9_])(?:4p13n|6p13app|p13n\.\.|p13app\.\.)')


def prepare(source):
    """Copy the harness and add the two path forks (crates.io sources plus the patches of two earlier packets)."""
    shutil.copytree(HERE/'harness', source)
    forks = load('vc13_forks', ITEMS/'RE-002-node115-part-vendored-crates-13-hyper-proto-drop/census.py')
    forks.forks(source)
    for patch in PATCHES:
        subprocess.run(['patch', '-p1', '--quiet', '-i', str(ITEMS/patch)], cwd=source/'hyper-fork', check=True)


def build(directory):
    source, target = directory/'src', directory/'target'
    if directory.exists():
        raise ValueError('DIR must not exist')
    directory.mkdir(parents=True)
    prepare(source)
    for unit in UNITS:
        features, app, library = unit.split('-')
        for old in (target/'release/deps').glob('p13app-*.rcgu.o'):
            old.unlink()
        env = dict(os.environ, RUSTFLAGS='-C save-temps -A warnings', CARGO_TARGET_DIR=str(target), CARGO_INCREMENTAL='0')
        subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--locked', '--quiet', '--manifest-path', str(source/'Cargo.toml'),
                        '--config', f'profile.release.package.p13app.codegen-units={app}',
                        '--config', f'profile.release.package.p13n.codegen-units={library}',
                        *(['--features', 'server-h2'] if features == 'h2' else [])], env=env, check=True)
        kept = directory/unit
        kept.mkdir()
        for path in sorted((target/'release/deps').glob('p13app-*.rcgu.o')):
            path.rename(kept/path.name)
        print('built', unit, len(list(kept.iterdir())), flush=True)
    shutil.rmtree(target)


def portable(symbol):
    return re.sub(r'\.llvm\.\d+$', '', symbol)


class Objects:
    """All object files of one build."""
    def __init__(self, directory):
        self.objects = []
        for path in sorted(directory.glob('p13app-*.rcgu.o')):
            if path.read_bytes()[:4] == b'\x7fELF':
                obj = insert.Object(path)
                obj.defined = {s[0]: s for s in obj.symbols if s[2] and s[2] < len(obj.heads) and s[0]}
                obj.cache, obj.links = {}, {}
                self.objects.append(obj)
        self.home = {}
        for obj in self.objects:
            for name, s in obj.defined.items():
                if s[1] != 3 and not name.startswith('.L'):
                    self.home.setdefault(name, obj)

    def content(self, obj, section):
        if section not in obj.cache:
            obj.cache[section] = obj.content(section)
            obj.links[section] = obj.relocations(section)
        return obj.cache[section], obj.links[section]

    def functions(self):
        for obj in self.objects:
            for name, kind, section, value, size in obj.symbols:
                if kind == 2 and section and size >= MINIMUM and not HARNESS.search(name):
                    code, links = self.content(obj, section)
                    yield obj, name, code[value:value+size], [(a-value, k, x, n) for a, k, x, n in links if value <= a < value+size]

    def constant(self, obj, name, addend, function):
        """Describe the object a PC-relative operand points to, independent of the object file."""
        if name not in obj.defined:
            obj = self.home.get(name)
            if obj is None:
                return dict(external=portable(name))
        _, kind, section, value, size = obj.defined[name]
        if kind == 2:
            return dict(function=portable(name))
        if kind == 3 and obj.names[section].startswith('.text.'):
            inner = [s[0] for s in obj.symbols if s[1] == 2 and s[2] == section and s[3] == addend+4]
            return dict(function=portable(inner[0]))
        data, links = self.content(obj, section)
        start = value+addend+4 if kind == 3 else value
        end = value+size if size else len(data)
        inside = [r for r in links if start <= r[0] < end]
        if inside and all(r[1] == 2 for r in inside):  # relative jump table
            own = obj.defined.get(function)
            rows = []
            for at, _, extra, symbol in inside:
                base = obj.defined.get(symbol)
                if at != start+4*len(rows):
                    break
                if base is None or base[2] != own[2]:
                    return dict(unchecked='relative table outside the function')
                rows.append(base[3]+extra-(at-start)-own[3])
            return dict(table=rows, at=start-value)
        if obj.heads[section][1] == 8:
            return dict(unchecked='zero-initialised data')
        if kind == 3:  # one object per section, or a pool of equal-sized constants
            pool = re.fullmatch(r'\.rodata\.cst(\d+)', obj.names[section])
            if pool:
                return dict(bytes=data[start:start+int(pool[1])].hex(), pointers=[], at=start)
            if '.str' in obj.names[section] or len({s[3] for s in obj.symbols if s[2] == section and s[1] != 3}) > 1:
                return dict(unchecked='shared section')
            size, inside = len(data), links
        blob = bytearray(data[value:value+size])
        if len(blob) == 24 and len(links_of := [r for r in inside if r[0] == value]) == 1 and len(inside) == 1:
            _, _, extra, symbol = links_of[0]
            target = obj if symbol in obj.defined else self.home.get(symbol)
            if target is not None and target.defined[symbol][1] != 2:
                at = target.defined[symbol]
                length, line, column = struct.unpack_from('<QII', blob, 8)
                text = self.content(target, at[2])[0][at[3]+extra:at[3]+extra+length] if length < 400 else b''
                if text.endswith(b'.rs'):
                    return dict(path=tail(text.decode()), line=line, column=column)
        pointers = []
        for at, _, _, _ in inside:
            blob[at-value:at-value+8] = bytes(8)
            pointers.append(at-value)
        return dict(bytes=bytes(blob).hex(), pointers=pointers)


def tail(path):
    """The part of a source path below the crate directory, with the crate name."""
    for mark, keep in ((r'.*/registry/src/[^/]+/([a-z0-9_-]+?)-\d+\.\d+\.\d+[^/]*/(.*)', 2), (r'.*z_vendor/([a-z0-9_-]+?)(?:-\d+\.\d+\.\d+)?/(.*)', 2),
                       (r'.*?((?:hyper|hyper-tls)-fork)/(.*)', 2), (r'(?:.*/)?library/(.*)', 1)):
        hit = re.fullmatch(mark, path)
        if hit:
            return '/'.join(hit.groups()[:keep])
    return path


def describe(objects, entry):
    obj, name, code, links = entry
    body, rows = bytearray(code), []
    for offset, kind, addend, symbol in links:
        body[offset:offset+4] = bytes(4)
        row = dict(offset=offset, kind=kind, addend=addend, symbol=portable(symbol))
        if kind == 2:
            found = objects.constant(obj, symbol, addend, name)
            if 'function' in found:
                row['symbol'] = found['function']
            else:
                row.update(constant=found)
                if symbol.startswith('.') or re.search(r'anon\.|^alloc_|^\.L', symbol):
                    row['symbol'] = 'constant'
        rows.append(row)
    table = next((i for i, n in enumerate(obj.names) if n == '.gcc_except_table.'+name), None)
    return bytes(body), rows, obj.content(table) if table else b''


def check(target, start, body, row, code):
    """Resolve one operand in the node and compare what the source says about it. A contradiction is an error."""
    offset, kind, addend = row['offset'], row['kind'], row['addend']
    value, = struct.unpack_from('<i', body, offset)
    where = (hex(start), offset, row['symbol'][:120])
    if kind in TLS:
        return dict(thread_offset=value-(addend+4 if kind == 22 else addend))
    address = start+offset+value-addend
    if kind in GOT:
        if kind in (41, 42) and target.data[target.offset(start+offset-2):target.offset(start+offset-2)+2] in (b'\x67\xe8',):
            return dict(destination=hex(address))
        if address in target.imports:
            if not row['symbol'].endswith(target.imports[address].split('@')[0]):
                raise ValueError((*where, target.imports[address]))
            return dict(imported=target.imports[address])
        if address not in target.relative:
            raise ValueError((*where, 'no slot', hex(address)))
        return dict(destination=hex(target.relative[address]))
    if kind in CALLS or address in target.fdes:
        if address in target.fdes:
            if 'constant' in row and 'external' not in row['constant']:
                raise ValueError((*where, 'code where data is expected'))
            return dict(destination=hex(address))
        name = target.plt_import(address)
        if name is None or not row['symbol'].endswith(name.split('@')[0]):
            raise ValueError((*where, hex(address), name))
        return dict(imported=name)
    want = row.get('constant')
    if want is None:
        raise ValueError((*where, 'data where code is expected'))
    if 'path' in want:
        size, line, column = struct.unpack('<QII', target.read(address+8, 16))
        path = tail(target.read(target.relative[address], size).decode())
        if (path, line, column) != (want['path'], want['line'], want['column']):
            raise ValueError((*where, 'location', path, line, column, want))
        return dict(location=f'{path}:{line}:{column}')
    if 'table' in want:
        place = address+want['at']
        got = [place+x-start for x in struct.unpack(f"<{len(want['table'])}i", target.read(place, 4*len(want['table'])))]
        if got != want['table']:
            raise ValueError((*where, 'jump table'))
        return dict(jump_table=len(got))
    if 'bytes' in want:
        address += want.get('at', 0)
        data = bytearray(target.read(address, len(want['bytes'])//2))
        for at in want['pointers']:
            if address+at not in target.relative and address+at not in target.imports:
                raise ValueError((*where, 'no pointer', at))
            data[at:at+8] = bytes(8)
        if data.hex() != want['bytes']:
            raise ValueError((*where, 'other constant', data.hex()[:80], want['bytes'][:80]))
        return dict(constant=len(data), pointers=len(want['pointers']))
    return dict(unchecked=True)


def same_function(target, one, two):
    """True if two node functions are copies: equal bytes when branch and RIP-relative operands are ignored."""
    if one not in target.fdes or two not in target.fdes:
        return False
    bodies = []
    for start in (one, two):
        code = bytearray(target.body(start))
        for i in insert_decoder().disasm(bytes(code), start):
            for at, size in ((i.disp_offset, i.disp_size) if 'rip' in i.op_str else (0, 0), (i.imm_offset, i.imm_size) if i.mnemonic == 'call' else (0, 0)):
                if size == 4:
                    code[i.address-start+at:i.address-start+at+4] = bytes(4)
        bodies.append(bytes(code))
    return bodies[0] == bodies[1]


def insert_decoder():
    import capstone
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    return decoder


def compare(target, start, code, rows, table):
    body = target.body(start)
    masked = {i for r in rows for i in range(r['offset'], r['offset']+4)}
    if len(body) != len(code) or any(a != b for i, (a, b) in enumerate(zip(code, body)) if i not in masked):
        raise ValueError(f'{start:#x} differs outside its relocation fields')
    lsda = target.fdes[start]['lsda']
    if bool(lsda) != bool(table) or (table and target.read(lsda, len(table)) != table):
        raise ValueError(f'{start:#x} has another exception table')
    operands, seen = [], {}
    for row in rows:
        found = check(target, start, body, row, code)
        location = found.get('location', '')
        if location and location.split('/')[0] in ('l1', 'base', 'node', 'net_utils'):
            raise ValueError(f'{start:#x} first-party location')
        if row['symbol'] != 'constant' and 'destination' in found:
            first = seen.setdefault(row['symbol'], found['destination'])
            if first != found['destination']:
                if not same_function(target, int(first, 16), int(found['destination'], 16)):
                    raise ValueError(f"{start:#x} sends {row['symbol']} to {first} and {found['destination']}")
                found = dict(**found, copy_of=first)
        operands.append(dict(offset=row['offset'], **found))
    return body, operands


def owner(symbol):
    """The crate that defines the function: for drop glue and impls the first named crate that is not the standard library."""
    v0 = re.match(r'_R', symbol)
    if v0:
        return 'std'
    if 'drop_in_place' in symbol:
        names = [n for n in re.findall(r'(?<![A-Za-z0-9_.])([a-z][a-z0-9_]*)\.\.', symbol) if n not in ('core', 'alloc', 'std')]
        return names[0] if names else 'core'
    path = symbol.split('$LT$', 1)[-1] if re.match(r'_ZN\d+_\$LT\$', symbol) else symbol
    path = re.sub(r'^(?:\$RF\$|mut\$u20\$)+', '', path)
    plain, impl = re.match(r'_ZN(\d+)(.*)', path), re.match(r'([a-z][a-z0-9_]*)\.\.', path)
    if impl:
        return impl[1]
    if plain and not plain[2].startswith('_$'):
        return plain[2][:int(plain[1])]
    return 'futures_util' if 'futures_util..' in symbol else 'core'


def free_extents(target):
    from byte_progress import load_registry
    owned = sorted((w['start'], w['end']) for w in load_registry(ROOT)['windows'] if w['target'] == 'node115' and REL not in w['evidence'])
    starts, by_size, i = {a for a, _ in owned}, defaultdict(list), 0
    for start in sorted(target.fdes):
        end = target.fdes[start]['end']
        while i < len(owned) and owned[i][1] <= start:
            i += 1
        if start not in starts and not (i < len(owned) and owned[i][0] < end):
            by_size[end-start].append(start)
    return by_size


def matches(target, directory, starts=None):
    """{start: {unit: [(symbol, code, rows, table)]}} for every free FDE that some build reproduces."""
    by_size, rejected = free_extents(target), {}
    if starts is not None:
        by_size = defaultdict(list)
        for s in starts:
            by_size[target.fdes[s]['end']-s].append(s)
    found = defaultdict(dict)
    for unit in UNITS:
        objects = Objects(directory/unit)
        for entry in objects.functions():
            _, name, code, links = entry
            masked = None
            for start in by_size.get(len(code), ()):
                body = target.body(start)
                if masked is None:
                    masked = {i for r in links for i in range(r[0], r[0]+4)}
                if len(code)-len(masked) < 36 or any(a != b for i, (a, b) in enumerate(zip(code, body)) if i not in masked):
                    continue
                source = describe(objects, entry)
                try:
                    compare(target, start, *source)
                except (KeyError, ValueError) as error:
                    rejected[start, unit] = str(error)[:260]
                    continue
                found[start].setdefault(unit, []).append((portable(name), *source))
    return found, {k: v for k, v in rejected.items() if k[0] not in found}


def assemble(target, chosen):
    """chosen: {start: (unit, symbol, code, rows, table)}"""
    index, functions, records, blob = {}, [], [], b''
    for start in sorted(chosen):
        unit, symbol, code, rows, table = chosen[start]
        if (unit, symbol) not in index:
            index[unit, symbol] = len(functions)
            functions.append(dict(symbol=symbol, crate=owner(symbol), build=unit, length=len(code), source_offset=len(blob),
                                  exception_table=table.hex(), relocations=rows))
            blob += code
        body, operands = compare(target, start, code, rows, table)
        at = index[unit, symbol]
        records.append(dict(start=start, end=start+len(body), function=at, source_offset=functions[at]['source_offset'],
                            target_body_sha256=sha256(body).hexdigest(), source_body_sha256=sha256(code).hexdigest(),
                            relocations=[dict(offset=r['offset'], width=4, kind=r['kind'], addend=r['addend'],
                                              **({'relaxation': 'gottpoff-ie-le'} if r['kind'] == 22 else {})) for r in rows],
                            operands=operands))
    crates, operand_kinds = defaultdict(lambda: [0, 0]), defaultdict(int)
    for r in records:
        crate = functions[r['function']]['crate']
        crates[crate][0] += 1
        crates[crate][1] += r['end']-r['start']
        for o in r['operands']:
            operand_kinds[next(k for k in o if k != 'offset')] += 1
    report = dict(work_item=HERE.name, target='node115', target_sha256=insert.SHA, compiler='rustc 1.95.0',
                  totals=dict(functions=len(functions), windows=len(records), bytes=sum(r['end']-r['start'] for r in records),
                              relocation_fields=sum(operand_kinds.values()), operands=dict(sorted(operand_kinds.items())),
                              crates=dict(sorted(crates.items()))),
                  functions=functions, records=records)
    return report, blob


def select(target, directory):
    found, rejected = matches(target, directory)
    chosen = {}
    for start, builds in found.items():
        unit = min(builds, key=UNITS.index)
        chosen[start] = (unit, *min(builds[unit], key=lambda e: e[0]))
    return assemble(target, chosen), rejected


def replay(target):
    old, blob = json.loads((HERE/'records.json').read_text(encoding="utf-8")), (HERE/'bodies.bin').read_bytes()
    chosen = {}
    for r in old['records']:
        f = old['functions'][r['function']]
        chosen[r['start']] = (f['build'], f['symbol'], blob[f['source_offset']:f['source_offset']+f['length']], f['relocations'],
                              bytes.fromhex(f['exception_table']))
    return assemble(target, chosen)


def register(report):
    shard = f"research/byte-windows/{CONFIG['shard']}.json"
    rows = []
    for i, r in enumerate(report['records']):
        f = report['functions'][r['function']]
        version = CONFIG['versions'].get(f['crate'], 'rustc 1.95.0')
        if f['crate'] == 'hyper':  # two copies are linked; only a panic location says which one a function comes from
            paths = {o['location'].split('/')[0] for o in r['operands'] if 'location' in o}
            version = '0.14.16 (z_forks/hyper-fork)' if 'hyper-fork' in paths else '0.14.29' if 'hyper' in paths else '(0.14.29 or the 0.14.16 fork)'
        if f['crate'] == 'hashbrown' and any('hashbrown-0.16.1' in o.get('location', '') for o in r['operands']):
            version = '0.16.1 (the copy in std 1.95.0)'
        rows.append(dict(id=f"{CONFIG['prefix']}{r['start']:x}", label=f"{f['crate']} {version} {f['symbol']} ({r['start']:#x})",
                         component='foundation', dependency='rust-std' if f['crate'] in ('core', 'alloc', 'std') else 'vendored-crates', target='node115',
                         start=r['start'], end=r['end'], target_body_sha256=r['target_body_sha256'],
                         source=dict(path=f'{REL}/bodies.bin', encoding='binary', offset=r['source_offset'], length=r['end']-r['start'],
                                     body_sha256=r['source_body_sha256']),
                         source_kind='rustc 1.95.0 ThinLTO build of published crates',
                         boundary_basis='Complete #115 .eh_frame FDE equals the ThinLTO function outside its relocation fields; exception table, '
                                        'jump tables, constants and panic locations are equal and every source symbol has one destination',
                         evidence=f'{REL}/records.json', relocations=dict(path=f'{REL}/records.json', pointer=['records', i, 'relocations'])))
    dump = lambda path, value: (ROOT/path).write_text(json.dumps(value, separators=(',', ':'))+'\n', encoding="utf-8")
    dump(shard, dict(schema_version=1, windows=rows))
    registry = json.loads((ROOT/'research/byte-windows.json').read_text(encoding="utf-8"))
    if shard not in registry['shards']:
        registry['shards'].append(shard)
    for name in ('bodies.bin', 'records.json'):
        registry['evidence_sha256'][f'{REL}/{name}'] = sha256((HERE/name).read_bytes()).hexdigest()
    dump('research/byte-windows.json', registry)
    print('registered', len(rows))


def main(argv):
    if argv[:1] == ['--build']:
        return build(Path(argv[1]).resolve())
    target = insert.Target()
    if argv[:1] == ['--builds']:
        starts = [r['start'] for r in json.loads((HERE/'records.json').read_text(encoding="utf-8"))['records']]
        found, _ = matches(target, Path(argv[1]), starts)
        for start in starts:
            print(hex(start), target.fdes[start]['end']-start, *sorted(found.get(start, ())))
        return
    if argv[:1] == ['--write']:
        (report, blob), rejected = select(target, Path(argv[1]))
        for other in argv[2:]:
            (again, code), _ = select(target, Path(other))
            if again != report or code != blob:
                raise ValueError('The builds differ')
        for key in sorted(rejected):
            print('rejected', hex(key[0]), target.fdes[key[0]]['end']-key[0], 'units', key[1], rejected[key])
        (HERE/'records.json').write_text(json.dumps(report, separators=(',', ':'))+'\n', encoding="utf-8")
        (HERE/'bodies.bin').write_bytes(blob)
    report, blob = replay(target)
    if json.loads((HERE/'records.json').read_text(encoding="utf-8")) != json.loads(json.dumps(report)) or blob != (HERE/'bodies.bin').read_bytes():
        raise ValueError('The packet is stale')
    print(json.dumps(report['totals']))
    if argv[:1] == ['--register']:
        register(report)


if __name__ == '__main__':
    main(sys.argv[1:])
