#!/usr/bin/env python3
"""Six short strings and three pointer tables that storage functions of node #115 name, from compiled code.

  verify.py                     compare records.json and compiled.bin with #115 (no compiler)
  verify.py --self-test         also run the corruption controls
  verify.py --rebuild DIR       compile every harness twice in DIR and require the same records; DIR must not exist
  verify.py --write DIR         --rebuild, then write records.json, compiled.bin and entries.json

An item is found from code: a compiled function has to equal the #115 function outside its relocation fields, its field
then names an object on both sides, and pointers or offsets inside that object lead to the next one. Every object on the
way has to be equal. The node is parsed and never run; nothing that is built is run either.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import struct
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
WI = HERE.parent
sys.path.insert(0, str(WI / 'RE-006-node115-transport-4of4-dec24-data-wave1'))
import data  # noqa: E402


def _strict_object_pairs_218_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def packet(name):
    spec = importlib.util.spec_from_file_location('unwind_wave2', WI / name / 'verify.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


unwind2 = packet('RE-009-node115-storage-4of4-dec24-unwind-wave2')
closure, placer, uc, ROOT, require = data.closure, data.placer, data.uc, data.ROOT, data.require
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402

FOLDER = str(HERE.relative_to(ROOT))


def plain(name):
    return lambda out, env: [closure.cargo(HERE / 'harness' / name, out, env)]


def journal_frame(out, env):
    """build.sh of RE-009-i3910-journal-frames, its slot record, with the dependency crates of the unwind packet."""
    deps, folder = closure.cargo(unwind2.HERE / 'harness/frames', out / 'deps', env), out / 'slot'
    source, common = WI / 'RE-009-i3910-journal-frames', ['--edition=2024', '-Ccodegen-units=16']
    folder.mkdir()
    unwind2.allocator(folder)
    shutil.copy(source / 'frame.rs', folder)
    unwind2.rustc(folder, env, *common, '--crate-type=rlib', '-Clinker-plugin-lto', source / 'lf.rs',
                  '-o', folder / 'liblf.rlib')
    unwind2.rustc(folder, env, *common, '-Clto=thin', '-Csave-temps', '-Cllvm-args=-inline-threshold=260',
                  '--cfg', 'slot',
                  *unwind2.externs(deps, 'chrono', 'node115_base', 'serde', 'alloy_primitives', 'serde_json'),
                  f'--extern=lf={folder}/liblf.rlib', '--crate-type=staticlib', folder / 'frame.rs',
                  '-o', folder / 'libframe.a')
    return [folder]


HARNESSES = {'checkpoint-savep': plain('checkpoint-savep'), 'db-shard-guards': plain('db-shard-guards'),
             'restore-mode-dispatch': plain('restore-mode-dispatch'), 'shard-router': plain('shard-router'),
             'archive-joins': plain('archive-joins'), 'journal-frame': journal_frame}

SHARD_DEBUG = r'RocksDbShard.*Debug.*fmt'
# harness, #115 function, compiled symbol, field, offsets followed inside the named objects, fields that must also be
# equal, and where #115 keeps the length that the reader uses (address, width)
STRINGS = [
    dict(harness='checkpoint-savep', window=0x422f320, symbol=r'save_height5savep17h', field=0xfb, path=[],
         length=(0x422f420, 4),
         component='foundation', dependency=None, what='file extension of the MessagePack branch of savep'),
    dict(harness='archive-joins', window=0x2a191e0, symbol=r'async_reader5block.*closure', field=0x63, path=[0],
         length=(0x6445160, 8),
         component='storage', dependency=None, what='text of the &str at 0x6445158'),
    dict(harness='journal-frame', window=0x38dcca0, symbol=r'5frame5frame', field=0xd6, path=[],
         component='foundation', dependency='vendored-crates', what='format template {:#x} of the ruint serializer'),
    dict(harness='restore-mode-dispatch', window=0x44681e0, symbol=r'copy_evm7restore', field=0x560, path=[0], length=(0x648b888, 8),
         component='storage', dependency=None, what='text of the &str at 0x648b880'),
    dict(harness='db-shard-guards', window=0x44e5d80, symbol=SHARD_DEBUG, field=0x11, path=[4], also=[0x6],
         length=(0x7d36c0, 8), component='storage', dependency=None, what='second name of the RocksDbShard Debug table 0x7d36d0'),
    dict(harness='db-shard-guards', window=0x5aa7780, symbol=SHARD_DEBUG, field=0x11, path=[4], also=[0x6],
         length=(0x93c668, 8), component='storage', dependency=None, what='second name of the RocksDbShard Debug table 0x93c678'),
]
ROUTER = r'shard_router5route17h'
TABLES = [dict(harness='db-shard-guards', window=0x1696b90, symbol=r'checkpoint_marker', field=0x5a, also=[0x65],
               what='name pointers of RocksDbShard')] + [
    dict(harness='shard-router', window=w, symbol=ROUTER, field=0xdc, what='prefix pointers of DbKind')
    for w in (0x3d4c7c0, 0x3d4cbe0, 0x3d4d000, 0x57c58d0, 0x57c5cf0, 0x57c6110)]


def members(path):
    """ELF members of an ar archive."""
    raw, at = path.read_bytes(), 8
    while at < len(raw):
        size = int(raw[at + 48:at + 58])
        if raw[at + 60:at + 64] == b'\x7fELF':
            yield raw[at + 60:at + 60 + size]
        at += 60 + size + size % 2


def load(folders):
    paths = sorted({p for f in folders for p in Path(f).rglob('*.o') if 'no-opt' not in p.name})
    blobs = [p.read_bytes() for p in paths]
    for folder in folders:
        for path in sorted(Path(folder).glob('*.a')):
            blobs += members(path)
    require(blobs, 'no objects')
    return placer.Build(blobs)


def resolve(build, obj, index):
    name, kind, sec, value, size = obj.syms[index]
    if sec == 0:
        found = build.find(obj.text(name))
        require(found, f'no definition of {obj.text(name)}')
        obj, sec, value, size, kind = found
    return obj, sec, value, size, kind


def extent(obj, sec, value, size, kind, plus):
    """(start, end) of the complete compiled object at symbol + plus."""
    raw, at, pool = obj.section(sec), value + plus, re.search(r'\.cst(\d+)$', obj.section_name(sec))
    if obj.sh[sec][2] & data.STRINGS:
        return at, raw.index(b'\0', at) + 1
    if pool:
        require(at % int(pool[1]) == 0, 'inside a constant')
        return at, at + int(pool[1])
    if kind == placer.SECTION:
        require(at == 0, 'inside a section')
        return 0, len(raw)
    require(plus == 0 and size, 'inside a symbol')
    return value, value + size


def walk(image, build, obj, sec, first, last, base):
    """Compare a compiled object with #115 at base, and everything that it names. Raises ValueError on a difference."""
    raw, kids = bytearray(obj.section(sec)[first:last]), []
    section = image.section(base, len(raw))
    require(raw and section, f'{base:#x}: extent')
    for place, (how, index, plus) in sorted(obj.relocations(sec).items()):
        if not first <= place < last:
            continue
        inside = place - first
        if how == placer.ABS64:
            require(base + inside in image.pointer, f'{base + inside:#x}: no RELATIVE entry')
            goal = image.pointer[base + inside]
        else:
            require(how == placer.PC32, f'{base:#x}: relocation {how}')
            goal = base + struct.unpack('<i', image.read(base + inside, 4))[0]
            raw[inside:inside + 4] = struct.pack('<i', goal - base)  # placed; its meaning is what goal holds
            plus -= inside
        to, tsec, value, size, kind = resolve(build, obj, index)
        require(to.section_name(tsec).startswith(data.DATA), f'{base:#x}: names code')
        start, end = extent(to, tsec, value, size, kind, plus)
        kids.append(dict(offset=inside, relocation=how, **walk(image, build, to, tsec, start, end, goal)))
    require(image.read(base, len(raw)) == bytes(raw), f'{base:#x}: bytes differ')
    return dict(address=base, size=len(raw), section=section, body=bytes(raw).hex(), names=kids)


def named(image, build, spec):
    """The object that spec's field names, compared. All compiled functions with this code and symbol have to agree."""
    start, found = spec['window'], []
    size = image.target.fdes[start]['end'] - start
    code = image.target.body(start, size)
    for obj in build.objects:
        for names, sec, offset, length in obj.functions():
            if length != size or not any(re.search(spec['symbol'], n) for n in names):
                continue
            body, fields = obj.body(sec, offset, size)
            if not (uc.same_code(body, fields, code) and obj.relaxed(sec, offset, body, code)):
                continue
            got = []
            for field in [spec['field'], *spec.get('also', [])]:
                kind, index, add = obj.relocations(sec)[offset + field]
                require((kind, add) == (placer.PC32, -4), f'{start:#x}+{field:#x}: relocation')
                to, tsec, value, width, what = resolve(build, obj, index)
                base = start + field + 4 + struct.unpack_from('<i', code, field)[0]
                got.append(walk(image, build, to, tsec, *extent(to, tsec, value, width, what, 0), base))
            found.append(dict(tree=got[0], masked=closure.sha(closure.masked(body, fields)),
                              fields=[list(f) for f in fields]))
    require(found, f'{start:#x}: no compiled function has its code')
    require(all(f['tree'] == found[0]['tree'] for f in found), f'{start:#x}: the compiled functions disagree')
    return found[0]


def leaf(tree, path):
    for offset in path:
        tree = next(k for k in tree['names'] if k['offset'] == offset)
    return tree


def measure(image, build, harness):
    """Records of one harness."""
    strings, tables = [], []
    for spec in [s for s in STRINGS if s['harness'] == harness]:
        have = named(image, build, spec)
        item = leaf(have['tree'], spec['path'])
        require(not item['names'], 'a string has no pointers')
        strings.append(dict(address=item['address'], size=item['size'], section=item['section'], body=item['body'],
                            component=spec['component'], dependency=spec['dependency'], what=spec['what'],
                            harness=harness, window=spec['window'], field=spec['field'], path=spec['path'],
                            length=list(spec['length']) if 'length' in spec else None,
                            operand=have['tree']['address'], code_sha256=have['masked'], code_fields=have['fields']))
    for spec in [s for s in TABLES if s['harness'] == harness]:
        have = named(image, build, spec)
        tree = have['tree']
        require(len(tree['names']) * 8 == tree['size'] and all(k['relocation'] == placer.ABS64 for k in tree['names']),
                'a table of pointers only')
        tables.append(dict(address=tree['address'], size=tree['size'], section=tree['section'], body=tree['body'],
                           what=spec['what'], harness=harness, window=spec['window'], field=spec['field'],
                           code_sha256=have['masked'], code_fields=have['fields'],
                           relocations=[dict(offset=k['offset'], width=8, kind=data.RELATIVE, addend=k['address'])
                                        for k in tree['names']],
                           pointees=[k['body'] for k in tree['names']]))
    return strings, tables


def rebuild(image, scratch):
    """Every harness twice, one at a time, each with an empty CARGO_HOME; the folder of a build is deleted at once."""
    scratch, turns = Path(scratch), []
    scratch.mkdir()
    for turn in 'ab':
        strings, tables = [], []
        for name, make in HARNESSES.items():
            home, out = scratch / 'home', scratch / 'out'
            home.mkdir()
            out.mkdir()
            try:
                one, two = measure(image, load(make(out, closure.environment(home))), name)
            finally:
                shutil.rmtree(out)
                shutil.rmtree(home)
            strings, tables = strings + one, tables + two
        turns.append((sorted(strings, key=lambda r: r['address']), sorted(tables, key=lambda r: r['window'])))
    scratch.rmdir()
    require(turns[0] == turns[1], 'the two builds differ')
    print(f'{len(HARNESSES)} harnesses built twice, no registry, empty CARGO_HOME: equal records')
    strings, tables = turns[0]
    merged = {}
    for row in tables:
        have = merged.setdefault(row['address'], {k: v for k, v in row.items()
                                                  if k not in ('window', 'field', 'code_sha256', 'code_fields')})
        require(all(have[k] == row[k] for k in have if k != 'readers'), 'readers of one table disagree')
        have.setdefault('readers', []).append({k: row[k] for k in ('window', 'field', 'code_sha256', 'code_fields')})
    offset = 0
    for row in [*strings, *(merged[a] for a in sorted(merged))]:
        row['offset'], offset = offset, offset + row['size']
    return dict(target_sha256=uc.SHA256, strings=strings, tables=[merged[a] for a in sorted(merged)])


def reader(image, start, field, fields, digest, operand):
    fde = image.target.fdes.get(start)
    require(fde, f'{start:#x}: not a function')
    code = image.target.body(start, fde['end'] - start)
    require(closure.sha(closure.masked(code, fields)) == digest, f'{start:#x}: code differs from the compiled function')
    require([field, 4] in fields, f'{start:#x}+{field:#x}: not a relocation field')
    to = start + field + 4 + struct.unpack_from('<i', code, field)[0]
    require(to == operand, f'{start:#x}+{field:#x} names {to:#x}, not {operand:#x}')


def check_string(image, row, body):
    where = f"{row['address']:#x}"
    require(len(body) == row['size'] and body.hex() == row['body'], f'{where}: compiled.bin')
    reader(image, row['window'], row['field'], row['code_fields'], row['code_sha256'], row['operand'])
    if row['length']:
        at, width = row['length']
        raw = image.read(at, width) if image.section(at, width) else image.target.body(at, width)
        require(int.from_bytes(raw, 'little') == row['size'], f'{where}: the reader uses another length')
    else:
        require(body[-1] == 0, f'{where}: neither a length nor a terminator')
    at = row['operand']
    for offset in row['path']:
        at = image.pointer[at + offset] if at + offset in image.pointer else \
            at + struct.unpack('<i', image.read(at + offset, 4))[0]
    require(at == row['address'], f'{where}: the function reaches {at:#x}')
    require(image.section(at, row['size']) == row['section'], f'{where}: section')
    require(image.read(at, row['size']) == body, f'{where}: bytes differ from #115')


def check_table(image, row, body):
    where, size = f"{row['address']:#x}", row['size']
    require(len(body) == size and body == bytes(size) and body.hex() == row['body'], f'{where}: compiled.bin')
    require(image.section(row['address'], size) == row['section'] == '.data.rel.ro', f'{where}: section')
    require(image.read(row['address'], size) == body, f'{where}: bytes differ from #115')
    for r in row['readers']:
        reader(image, r['window'], r['field'], r['code_fields'], r['code_sha256'], row['address'])
    require([r['offset'] for r in row['relocations']] == list(range(0, size, 8)), f'{where}: slots')
    require(len(row['pointees']) == len(row['relocations']), f'{where}: one pointee per slot')
    for r, text in zip(row['relocations'], row['pointees']):
        text, slot = bytes.fromhex(text), row['address'] + r['offset']
        require(image.pointer.get(slot) == r['addend'], f'{where}+{r["offset"]:#x}: .rela.dyn addend')
        require(image.section(r['addend'], len(text)) == '.rodata' and image.read(r['addend'], len(text)) == text,
                f'{where}+{r["offset"]:#x}: pointee differs')


def entry(row):
    digest = row_sha(row)
    out = dict(id=f"node115-storage-small-{row['address']:x}", target='node115', component=row['component'],
               label=f"{row['what']}: {ascii(bytes.fromhex(row['body']).decode('latin-1'))}, reached from "
                     f"{row['window']:#x}+{row['field']:#x}",
               section=row['section'], address=row['address'], size=row['size'], target_body_sha256=digest,
               source=dict(path=f'{FOLDER}/compiled.bin', encoding='binary', offset=row['offset'], length=row['size'],
                           body_sha256=digest),
               source_kind='rustc 1.95.0 object data of the reconstructed reader',
               boundary_basis='Complete compiled constant or input section, reached from a function whose code equals #115',
               evidence=f'{FOLDER}/records.json', relocations=None)
    if row['dependency']:
        out['dependency'] = row['dependency']
    return out


def row_sha(row):
    return hashlib.sha256(bytes.fromhex(row['body'])).hexdigest()


def entries(records):
    return dict(schema_version=1, windows=[], data_windows=[entry(r) for r in records['strings']])


def tool(image, records, blob):
    """What tools/byte_progress.py makes of the items: strings are accepted, tables of RELATIVE words refused."""
    for row in records['strings']:
        body = blob[row['offset']:row['offset'] + row['size']]
        got = byte_progress.compare_data(body, image.read(row['address'], row['size']), [], {}, row['address'])
        require(got['raw_equal'] and got['non_relocation_bytes'] == row['size'], 'compare_data')
    for row in records['tables']:
        slots = {row['address'] + r['offset']: (8, r['addend']) for r in row['relocations']}
        try:
            byte_progress.compare_data(bytes(row['size']), image.read(row['address'], row['size']), row['relocations'],
                                       slots, row['address'])
        except ValueError as error:
            print(f"tool refuses table {row['address']:#x}: {error}")
        else:
            raise SystemExit('the tool accepts tables of pointers now: register them and drop the exception')


def controls(image, records, blob):
    count = 0

    def refuse(name, check, row, body):
        nonlocal count
        try:
            check(image, row, body)
        except (ValueError, KeyError) as error:
            count += 1
            print(f'control rejected: {name} ({error})')
        else:
            raise SystemExit(f'control accepted: {name}')

    def cut(row):
        return blob[row['offset']:row['offset'] + row['size']]

    for row in records['strings']:
        body, name = cut(row), f"{row['address']:#x}"
        flipped = bytes([body[0] ^ 1]) + body[1:]
        refuse(f'{name} one bit', check_string, dict(row, body=flipped.hex()), flipped)
        refuse(f'{name} one byte short', check_string,
               dict(row, size=row['size'] - 1, body=body[:-1].hex()), body[:-1])
        moved = image.read(row['address'] + 1, row['size'])
        refuse(f'{name} one byte later', check_string, dict(row, address=row['address'] + 1, body=moved.hex()), moved)
        refuse(f'{name} other field', check_string, dict(row, field=row['code_fields'][0][0] ^ 1), body)
        refuse(f'{name} code digest', check_string, dict(row, code_sha256='0' * 64), body)
    for row in records['tables']:
        name, body = f"{row['address']:#x}", cut(row)
        for i in range(len(row['relocations'])):
            bad = copy.deepcopy(row)
            bad['relocations'][i]['addend'] += 1
            refuse(f'{name} addend {i}', check_table, bad, body)
            bad = copy.deepcopy(row)
            text = bytearray.fromhex(bad['pointees'][i])
            text[0] ^= 1
            bad['pointees'][i] = text.hex()
            refuse(f'{name} pointee {i}', check_table, bad, body)
        bad = copy.deepcopy(row)
        bad['relocations'][0]['addend'], bad['relocations'][1]['addend'] = (
            bad['relocations'][1]['addend'], bad['relocations'][0]['addend'])
        refuse(f'{name} two slots exchanged', check_table, bad, body)
        bad = copy.deepcopy(row)
        del bad['relocations'][-1], bad['pointees'][-1]
        refuse(f'{name} last slot missing', check_table, bad, body)
        refuse(f'{name} next address', check_table, dict(row, address=row['address'] + 8), body)
    print(f'{count} controls rejected')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--self-test', action='store_true')
    ap.add_argument('--rebuild', metavar='DIR')
    ap.add_argument('--write', metavar='DIR')
    args = ap.parse_args()
    image = data.Image()
    if args.rebuild or args.write:
        built = rebuild(image, args.write or args.rebuild)
        if args.write:
            (HERE / 'records.json').write_text(json.dumps(built, indent=1) + '\n')
            (HERE / 'compiled.bin').write_bytes(b''.join(bytes.fromhex(r['body'])
                                                         for r in built['strings'] + built['tables']))
            (HERE / 'entries.json').write_text(json.dumps(entries(built), indent=1) + '\n')
        require(built == json.loads((HERE / 'records.json').read_text()), 'the rebuild does not give records.json')
        print('rebuilt records equal records.json')
    records, blob = json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_218_2334), (HERE / 'compiled.bin').read_bytes()
    require(records['target_sha256'] == uc.SHA256, 'target')
    require(sum(r['size'] for r in records['strings'] + records['tables']) == len(blob), 'compiled.bin length')
    for row in records['strings']:
        body = blob[row['offset']:row['offset'] + row['size']]
        check_string(image, row, body)
        print(f"{row['address']:#x} {row['size']:2} B equal {body!r} from {row['window']:#x}+{row['field']:#x}")
    for row in records['tables']:
        check_table(image, row, blob[row['offset']:row['offset'] + row['size']])
        print(f"{row['address']:#x} {row['size']} B, {len(row['relocations'])} pointers equal, readers "
              + ' '.join(f"{r['window']:#x}" for r in row['readers']))
    require(entries(records) == json.loads((HERE / 'entries.json').read_text()), 'entries.json is not records.json')
    tool(image, records, blob)
    if args.self_test:
        controls(image, records, blob)
    print(f"PASS: {len(records['strings'])} strings, {sum(r['size'] for r in records['strings'])} bytes; "
          f"{len(records['tables'])} tables, {sum(len(r['relocations']) for r in records['tables'])} pointers")


if __name__ == '__main__':
    main()
