"""Match parse_number (0x421e630), the Decimal text to f64 parser of the #115 vote_global number readers.

Without arguments: replay bodies.bin and records.json against the target.
--build DIR compiles the workspace in a new directory and requires the same result.
--write stores the result of --build and registers the windows.
"""
import argparse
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
INDEX, SHARD = ROOT / 'research/byte-windows.json', ROOT / 'research/byte-windows/action-wire-i3912-vote-global-parse-number.json'
COPIES = {'parse_number': (0x421e630,)}
# The only uses of parse_number: GOT slot 0x64e6ae8, read by the functions in USERS (printed by this script).
SLOT, USERS = 0x64e6ae8, (0x28cd7a0, 0x28d8ad0, 0x28d8c30, 0x538cd30, 0x5397b50, 0x53a2970, 0x53a2ad0)
PLT32, GOTPCREL = 4, (9, 41, 42)
# Where each source symbol must lead in the target. Read from the target's operands; every use of a
# symbol in any of the six functions has to agree, and different symbols may not share a destination.
DESTINATIONS = {'parse_decimal': 0x43099f0, 'to_f64': 0x5c44b40, 'drop_in_place<Error>': 0x42320d0, '_rjem_sdallocx': 0x635de30, '_Unwind_Resume': 0x63f0a50}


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


def short(symbol):
    if symbol.startswith('_ZN4core3ptr') and 'drop_in_place$LT$dec..Error$GT$' in symbol:
        return 'drop_in_place<Error>'
    return next((name for name in DESTINATIONS if re.search(rf'\d{name}17h|^{name}$', symbol)), symbol)


def functions(path):
    """Compiled body of parse_number in one ELF object with its relocations."""
    data = path.read_bytes()
    table = sections(data)
    part = lambda s: data[s['offset']:s['offset'] + s['size']]
    named = {s['name']: s for s in table}
    strings = part(named['.strtab'])
    symbols = [(strings[n:strings.index(b'\0', n)].decode(), info & 15, shndx, value, size)
               for n, info, _, shndx, value, size in struct.iter_unpack('<IBBHQQ', part(named['.symtab']))]
    for name, kind, shndx, value, size in symbols:
        match = re.search(r'^_ZN3ext\d+(\w+)17h[0-9a-f]{16}E', name)
        if kind == 2 and match and match[1] in COPIES:
            section, fields = table[shndx], []
            for at, info, addend in struct.iter_unpack('<QQq', part(named['.rela' + section['name']])):
                symbol = symbols[info >> 32]
                fields.append(dict(offset=at - value, width=4, kind=info & 0xffffffff, addend=addend,
                                   symbol=short(symbol[0] or table[symbol[2]]['name'].removeprefix('.text.'))))
            yield match[1], part(section)[value:value + size], sorted(fields, key=lambda f: (f['offset'], f['width'], f['kind'], f['addend'], str(f['symbol'])))


def build(target):
    require(not target.exists() or not any(target.iterdir()), f'{target} must be a new or empty directory')
    environment = dict(os.environ, RUSTFLAGS='-C save-temps', CARGO_TARGET_DIR=str(target.resolve()))
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--target', TRIPLE,
                    '--manifest-path', str(HERE / 'Cargo.toml')], check=True, env=environment)
    found = {}
    for path in sorted(target.glob(f'{TRIPLE}/release/deps/app-*.ext-*.rcgu.o')):
        for name, body, fields in functions(path):
            require(found.setdefault(name, (body, fields)) == (body, fields), f'{name} has two bodies')
    require(set(found) == set(COPIES), 'a function is missing')
    result, data = [], b''
    for name, starts in COPIES.items():
        body, fields = found[name]
        result += [dict(start=s, end=s + len(body), function=name, source_offset=len(data), source_length=len(body),
                        source_body_sha256=digest(body), relocations=fields) for s in starts]
        data += body
    return result, data


def measure(image, stored, data):
    total, seen = dict(functions=0, bytes=0, raw_equal=0, relocations=0), {}
    for record in stored:
        start, size = record['start'], record['end'] - record['start']
        require(image.ends.get(start) == record['end'], f'{start:#x} is not a whole function')
        body, target = data[record['source_offset']:][:size], image.body(start)
        require(digest(body) == record['source_body_sha256'], 'source body')
        require(compare(body, target, record['relocations'])['relocation_qualified'], f'{start:#x} differs')
        for field in record['relocations']:
            require(field['symbol'] in DESTINATIONS, f"unknown symbol {field['symbol']}")
            require(image.destination(start, field) == DESTINATIONS[field['symbol']],
                    f"{start + field['offset']:#x} does not lead to {field['symbol']}")
            seen[field['symbol']] = DESTINATIONS[field['symbol']]
        total['functions'] += 1
        total['bytes'] += size
        total['raw_equal'] += sum(a == b for a, b in zip(body, target))
        total['relocations'] += len(record['relocations'])
    require(seen == DESTINATIONS and len(set(seen.values())) == len(seen), 'destinations')
    return total


def callers(image):
    """Direct calls to parse_number and indirect calls through its GOT slot, as (site, kind)."""
    text = next(s for s in image.sections if s['name'] == '.text')
    body, sites = image.data[text['offset']:text['offset'] + text['size']], []
    require(image.relative.get(SLOT) == COPIES['parse_number'][0], 'GOT slot')
    require([a for a, v in image.relative.items() if v == COPIES['parse_number'][0]] == [SLOT], 'other pointers')
    for match in re.finditer(rb'(?=[\xe8\xe9])', body):
        at = match.start()
        if at + 5 <= len(body) and text['address'] + at + 5 + struct.unpack_from('<i', body, at + 1)[0] == COPIES['parse_number'][0]:
            sites.append((text['address'] + at, 'direct'))
    for match in re.finditer(rb'(?=\xff[\x15\x25])', body):
        at = match.start()
        if at + 6 <= len(body) and text['address'] + at + 6 + struct.unpack_from('<i', body, at + 2)[0] == SLOT:
            sites.append((text['address'] + at, 'slot'))
    return sites


def register(image, stored):
    shard = json.loads(SHARD.read_text()) if SHARD.exists() else dict(schema_version=1, windows=[])
    shard['windows'] = [w for w in shard['windows'] if not w['source']['path'].startswith(REL + '/')]
    taken = [w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115' and not w['source']['path'].startswith(REL + '/')]
    for index, r in enumerate(stored):
        require(not any(w['start'] < r['end'] and r['start'] < w['end'] for w in taken), f"{r['start']:#x} is registered")
        shard['windows'].append(dict(
            id=f"node115-vote-global-{r['function'].replace('_', '-')}-{r['start']:x}",
            label=f"vote_global number parser: Decimal text to f64, error 0xaf without a float value, 0x154 unless finite and not negative ({r['start']:#x})",
            component='action-wire',
            target='node115', start=r['start'], end=r['end'], target_body_sha256=digest(image.body(r['start'])),
            source=dict(path=f'{REL}/bodies.bin', encoding='binary', offset=r['source_offset'],
                        length=r['source_length'], body_sha256=r['source_body_sha256']),
            source_kind='first-party clean-room rebuild',
            boundary_basis='Complete #115 .eh_frame FDE and rustc 1.95.0 STT_FUNC, every relocation destination checked',
            evidence=f'{REL}/records.json',
            relocations=dict(path=f'{REL}/records.json', pointer=['records', index, 'relocations'])))
    SHARD.write_text(json.dumps(shard, separators=(',', ':'), ensure_ascii=False) + '\n')
    index = json.loads(INDEX.read_text())
    if SHARD.relative_to(ROOT).as_posix() not in index['shards']:
        index['shards'].append(SHARD.relative_to(ROOT).as_posix())
    for name in ('records.json', 'bodies.bin'):
        index['evidence_sha256'][f'{REL}/{name}'] = digest((HERE / name).read_bytes())
    INDEX.write_text(json.dumps(index, separators=(',', ':'), ensure_ascii=False) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, metavar='DIR')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    image = Image(NODE.read_bytes())
    document, bodies = HERE / 'records.json', HERE / 'bodies.bin'
    if args.build:
        found, data = build(args.build)
        text = json.dumps(dict(target_sha256=SHA, records=found), indent=1) + '\n'
        if args.write:
            document.write_text(text)
            bodies.write_bytes(data)
        require(document.read_text() == text and bodies.read_bytes() == data, 'build differs from stored result')
    stored = json.loads(document.read_text())['records']
    print(json.dumps(measure(image, stored, bodies.read_bytes())))
    sites = callers(image)
    inside = {s: next((e for e in USERS if e <= s < image.ends[e]), None) for s, _ in sites}
    require(all(inside.values()) and {k for _, k in sites} == {'slot'}, 'a use from another function')
    require(sorted(set(inside.values())) == sorted(USERS), 'a user without a call')
    print('calls', len(sites), 'through slot', hex(SLOT), 'from', ', '.join(f'{e:#x}' for e in sorted(set(inside.values()))))
    if args.write:
        register(image, stored)
        print('registered', len(stored))


if __name__ == '__main__':
    main()
