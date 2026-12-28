"""Match drop glue and `next` of owning L1Map iterators in node #115.

Without arguments: replay bodies.bin and records.json against the target.
--build DIR compiles the crate in a new directory and requires the same result.
--write stores the result of --build and registers the windows no other packet holds.
"""
import argparse
import bisect
import collections
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, digest, load_registry, require  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

NODE = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TRIPLE = 'x86_64-unknown-linux-gnu'
INDEX, SHARD = ROOT / 'research/byte-windows.json', ROOT / 'research/byte-windows/fp-action-wire.json'
EXECUTORS = 0x28cd7a0, 0x538cd30, 0x5397b50
PLT32, GOTPCREL = 4, (9, 41, 42)
# Functions outside this crate, fixed by earlier packets. Everything else a body calls is compiled here too
# and has to equal the function the target calls.
EXTERNAL = {'_rjem_sdallocx': 0x635de30, '_Unwind_Resume': 0x63f0a50, 'unwrap_failed': 0x1680c10}
DROP, NEXT = 'drop_in_place$LT$ext..IntoIter$LT$', re.compile(r'\$LT\$ext\.\.IntoIter\$LT\$.*\.\.Iterator\$GT\$4next17h')


class Image:
    def __init__(self, data):
        require(digest(data) == SHA, 'wrong target')
        self.data, self.sections = data, [s for s in sections(data) if s['address'] and s['type'] != 8]
        self.ends = {r['start']: r['end'] for r in eh_frame_records(data)[1]}
        table = next(s for s in self.sections if s['name'] == '.rela.dyn')
        self.relative = {at: addend for at, info, addend in
                         struct.iter_unpack('<QQq', data[table['offset']:table['offset'] + table['size']]) if info == 8}

    def at(self, address, size):
        s = next(s for s in self.sections if s['address'] <= address and address + size <= s['address'] + s['size'])
        start = s['offset'] + address - s['address']
        return self.data[start:start + size]

    def body(self, start):
        return self.at(start, self.ends[start] - start)

    def destination(self, start, field):
        at = start + field['offset']
        address = at - field['addend'] + struct.unpack('<i', self.at(at, 4))[0]
        return self.relative.get(address) if field['kind'] in GOTPCREL else address


    def location(self, address):
        """The core::panic::Location at `address` as path:line:column, or None."""
        if self.relative.get(address) is None:
            return None
        size, line, column = struct.unpack('<QII', self.at(address + 8, 16))
        return f'{self.at(self.relative[address], size).decode()}:{line}:{column}' if size < 256 else None


def short(name):
    return 'unwrap_failed' if name.startswith('_RNvNtCs') and name.endswith('_4core6option13unwrap_failed') else name


def compiled(target):
    """Every STT_FUNC of the crate's objects: name -> (body, relocations), and `next` -> its layout."""
    found, layouts = {}, {}
    for path in sorted(target.glob(f'{TRIPLE}/release/deps/app-*.ext.*.rcgu.o')):
        data = path.read_bytes()
        if data[:4] != b'\x7fELF':
            continue
        table = sections(data)
        part = lambda s: data[s['offset']:s['offset'] + s['size']]
        named = {s['name']: s for s in table}
        strings = part(named['.strtab'])
        symbols = [(strings[n:strings.index(b'\0', n)].decode(), info & 15, shndx, value, size)
                   for n, info, _, shndx, value, size in struct.iter_unpack('<IBBHQQ', part(named['.symtab']))]
        def location(index):
            # A panic Location: path pointer, path length, line, column.
            section = table[index]
            (_, info, addend), = struct.iter_unpack('<QQq', part(named['.rela' + section['name']]))
            size, line, column = struct.unpack('<8xQII', part(section))
            text = table[symbols[info >> 32][2]]
            return f'Location {part(text)[symbols[info >> 32][3] + addend:][:size].decode()}:{line}:{column}'

        def target_of(symbol):
            if symbol[2] and symbol[2] < len(table) and table[symbol[2]]['name'].startswith('.data.rel.ro'):
                return location(symbol[2])
            return short(symbol[0] or table[symbol[2]]['name'].removeprefix('.text.'))

        # A row of the crate's table names drop glue, `next` and `next_back` of one layout, in this order.
        for s in table:
            if s['name'].startswith('.rela.data.rel.ro'):
                names = [symbols[info >> 32][0] for _, info, _ in sorted(struct.iter_unpack('<QQq', part(s)))]
                for drop, following in zip(names, names[1:]):
                    if DROP in drop and NEXT.search(following):
                        require(layouts.setdefault(following, clean(drop)) == clean(drop), 'one next, two layouts')
        for name, kind, shndx, value, size in symbols:
            if kind != 2 or not size or shndx >= len(table):
                continue
            section, fields = table[shndx], []
            rela = named.get('.rela' + section['name'])
            for at, info, addend in struct.iter_unpack('<QQq', part(rela) if rela else b''):
                symbol = symbols[info >> 32]
                if value <= at < value + size:
                    fields.append(dict(offset=at - value, width=4, kind=info & 0xffffffff, addend=addend,
                                       symbol=target_of(symbol)))
            entry = part(section)[value:value + size], sorted(fields, key=lambda f: f['offset'])
            require(found.setdefault(name, entry) == entry, f'{name} has two bodies')
    return found, layouts


def outside(symbol):
    return symbol in EXTERNAL or str(symbol).startswith('Location ')


def reached(functions, name):
    """The function and every compiled function it leads to."""
    seen, queue = [], [name]
    while queue:
        at = queue.pop()
        if at not in seen:
            seen.append(at)
            queue += [f['symbol'] for f in functions[at][1] if not outside(f['symbol'])]
    return seen


def mismatch(image, functions, name, start, assumed=None):
    """Why the target function at `start` is not `name`, following calls; None when all of it agrees."""
    assumed = {} if assumed is None else assumed
    if name in assumed:
        return None if assumed[name] == start else f'{name} at two addresses'
    assumed[name] = start
    body, fields = functions[name]
    if start not in image.ends or image.ends[start] - start != len(body):
        return f'{start:#x} is not a whole function of {len(body)} bytes'
    if not compare(body, image.body(start), fields)['relocation_qualified']:
        return f'{start:#x} differs from {name}'
    for field in fields:
        symbol, to = field['symbol'], image.destination(start, field)
        if symbol in EXTERNAL:
            if to != EXTERNAL[symbol]:
                return f"{start + field['offset']:#x} does not lead to {symbol}"
        elif str(symbol).startswith('Location '):
            if image.location(to) != symbol.removeprefix('Location '):
                return f"{start + field['offset']:#x} does not lead to {symbol}"
        elif symbol not in functions:
            return f'unknown symbol {symbol}'
        else:
            why = mismatch(image, functions, symbol, to, assumed)
            if why:
                return why
    return None


def build(target):
    require(not target.exists() or not any(target.iterdir()), f'{target} must be a new or empty directory')
    environment = dict(os.environ, RUSTFLAGS='-C save-temps', CARGO_TARGET_DIR=str(target.resolve()))
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--target', TRIPLE,
                    '--manifest-path', str(HERE / 'Cargo.toml')], check=True, env=environment)
    return compiled(target)


def clean(name):
    """Type arguments of the compiled function, readable."""
    name = re.sub(r'^.*?IntoIter\$LT\$|\$GT\$\$GT\$17h[0-9a-f]{16}E.*$', '', name)
    for a, b in (('$LT$', '<'), ('$GT$', '>'), ('$LP$', '('), ('$RP$', ')'), ('$C$', ', '), ('$u5b$', '['), ('$u5d$', ']'),
                 ('$u3b$', ';'), ('$u20$', ' '), ('alloc..string..', ''), ('alloc..vec..', ''), ('core..option..', ''),
                 ('ext..', ''), ('_usize', '')):
        name = name.replace(a, b)
    return name


def search(image, functions):
    sizes = collections.defaultdict(list)
    for start, end in image.ends.items():
        sizes[end - start].append(start)
    records, refused = [], []
    for name in sorted(n for n in functions if DROP in n or NEXT.search(n)):
        for start in sizes[len(functions[name][0])]:
            if compare(functions[name][0], image.body(start), functions[name][1])['relocation_qualified']:
                why = mismatch(image, functions, name, start)
                (refused if why else records).append((start, name, why))
    starts = [r[0] for r in records]
    left = sorted({(start, why) for start, _, why in refused if start not in starts})
    for start, why in left:
        print('refused', hex(start), why)
    require(len(starts) == len(set(starts)), 'a function matches two layouts')
    return sorted(records)


def store(functions, layouts, found):
    """Number the functions that the records reach, so that hashes in symbol names do not matter."""
    names, data, table = {}, b'', []
    for _, name, _ in found:
        for n in reached(functions, name):
            names.setdefault(n, len(names))
    for name in names:
        body, fields = functions[name]
        table.append(dict(name=re.sub(r'17h[0-9a-f]{16}E.*$', '', name), offset=len(data), length=len(body),
                          sha256=digest(body), relocations=[
                              dict(f, symbol=f['symbol'] if outside(f['symbol']) else names[f['symbol']])
                              for f in fields]))
        data += body
    records = [dict(start=s, end=s + len(functions[n][0]), what='drop' if DROP in n else 'next', layout=clean(n) if DROP in n else layouts[n], function=names[n],
                    source_offset=table[names[n]]['offset'], source_body_sha256=table[names[n]]['sha256'],
                    relocations=table[names[n]]['relocations']) for s, n, _ in found]
    return dict(target_sha256=SHA, functions=table, records=records), data


def measure(image, stored, data):
    functions = {}
    for number, f in enumerate(stored['functions']):
        functions[number] = data[f['offset']:][:f['length']], f['relocations']
        require(digest(functions[number][0]) == f['sha256'], 'source body')
    total = dict(functions=0, bytes=0, raw_equal=0, relocations=0, callees=0)
    callees = set()
    for r in stored['records']:
        require(image.ends.get(r['start']) == r['end'], f"{r['start']:#x} is not a whole function")
        assumed = {}
        why = mismatch(image, functions, r['function'], r['start'], assumed)
        require(not why, why)
        body = functions[r['function']][0]
        source = stored['functions'][r['function']]
        require((r['source_offset'], r['source_body_sha256'], r['relocations']) ==
                (source['offset'], source['sha256'], source['relocations']), 'record and function differ')
        total['functions'] += 1
        total['bytes'] += len(body)
        total['raw_equal'] += sum(a == b for a, b in zip(body, image.body(r['start'])))
        total['relocations'] += len(functions[r['function']][1])
        callees |= set(assumed.values()) - {r['start']}
    total['callees'] = len(callees)
    return total


def executor_calls(image, stored):
    """Records that a vote_global executor calls directly: start -> executors."""
    wanted, called = {r['start'] for r in stored['records']}, collections.defaultdict(set)
    for executor in EXECUTORS:
        body = image.body(executor)
        for match in re.finditer(rb'(?=\xe8)', body[:-4]):
            at = match.start()
            to = executor + at + 5 + struct.unpack_from('<i', body, at + 1)[0]
            if to in wanted:
                called[to].add(executor)
    return dict(called)


def windows(image, stored):
    called, seen, result = executor_calls(image, stored), set(), []
    for index, r in enumerate(stored['records']):
        source, reuse = stored['functions'][r['function']], r['function'] in seen
        seen.add(r['function'])
        result.append(dict(
            id=f"node115-fp-i3912-l1map-into-iter-{r['what']}-{r['start']:x}",
            label=f"{'drop glue' if r['what'] == 'drop' else 'next'} of the owning L1Map<{r['layout']}> iterator ({r['start']:#x})",
            component='action-wire' if r['start'] in called else 'foundation', target='node115',
            start=r['start'], end=r['end'], target_body_sha256=digest(image.body(r['start'])),
            source=dict(path=f'{REL}/bodies.bin', encoding='binary', offset=source['offset'],
                        length=source['length'], body_sha256=source['sha256']),
            source_kind='first-party clean-room rebuild' + (
                ' (reused for an additional target copy of the same compiled body)' if reuse else ''),
            boundary_basis='Complete #115 .eh_frame FDE and rustc 1.95.0 STT_FUNC; every callee matches as well',
            evidence=f'{REL}/records.json',
            relocations=dict(path=f'{REL}/records.json', pointer=['records', index, 'relocations'])))
    return result


def one_destination(image, stored, free):
    """Rule (h): a compiled body may back several windows only when every relocation leads to the same address.

    The copies in other parts of the node call their own copies of the callees. measure() shows that those callees
    are equal, but of each body only one destination set is registered: the one the executors use most, else the
    lowest.
    """
    called, sets = executor_calls(image, stored), collections.defaultdict(lambda: collections.defaultdict(list))
    for r, w in zip(stored['records'], windows(image, stored)):
        if free(w):
            fields = stored['functions'][r['function']]['relocations']
            sets[r['function']][tuple(image.destination(r['start'], f) for f in fields)].append(w)
    return [w for group in sets.values()
            for w in max(group.values(), key=lambda ws: (sum(w['start'] in called for w in ws), -ws[0]['start']))]


def register(image, stored):
    taken = sorted((w['start'], w['end']) for w in load_registry(ROOT)['windows']
                   if w['target'] == 'node115' and not w['source']['path'].startswith(REL + '/'))
    free = lambda w: not any(end > w['start'] for _, end in taken[:bisect.bisect_left(taken, (w['end'],))][-4:])
    shard = json.loads(SHARD.read_text(encoding="utf-8"))
    added = sorted(one_destination(image, stored, free), key=lambda w: w['start'])
    shard['windows'] = [w for w in shard['windows'] if not w['source']['path'].startswith(REL + '/')] + added
    SHARD.write_text(json.dumps(shard, separators=(',', ':'), ensure_ascii=False) + '\n', encoding="utf-8")
    index = json.loads(INDEX.read_text(encoding="utf-8"))
    for name in ('records.json', 'bodies.bin'):
        index['evidence_sha256'][f'{REL}/{name}'] = digest((HERE / name).read_bytes())
    INDEX.write_text(json.dumps(index, separators=(',', ':'), ensure_ascii=False) + '\n', encoding="utf-8")
    return added


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, metavar='DIR')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    image = Image(NODE.read_bytes())
    document, bodies = HERE / 'records.json', HERE / 'bodies.bin'
    if args.build:
        functions, layouts = build(args.build)
        found, data = store(functions, layouts, search(image, functions))
        text = json.dumps(found, indent=1) + '\n'
        if args.write:
            document.write_text(text, encoding="utf-8")
            bodies.write_bytes(data)
        require(document.read_text(encoding="utf-8") == text and bodies.read_bytes() == data, 'build differs from stored result')
    stored = json.loads(document.read_text(encoding="utf-8"))
    print(json.dumps(measure(image, stored, bodies.read_bytes())))
    called = executor_calls(image, stored)
    print('called by a vote_global executor:', len(called), sum(image.ends[s] - s for s in called))
    if args.write:
        added = register(image, stored)
        print('registered', len(added), sum(w['end'] - w['start'] for w in added))


if __name__ == '__main__':
    main()
