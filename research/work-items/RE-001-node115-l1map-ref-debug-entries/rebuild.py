"""Rebuild <&L1Map as Debug>::fmt (probe.rs with the frozen l1_map.rs) and compare it with node 115.

Without arguments: replay bodies.bin and comparison.json against the target.
--build DIR   compile probe.rs with rustc 1.95.0 (ThinLTO, 16 codegen units, saved objects) into the new or empty DIR,
              select the functions named in SELECT, and search all unregistered complete .text FDEs.
--write       store the result (bodies.bin, comparison.json) and register the windows.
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
SHARD = ROOT / 'research/byte-windows/fp-foundation.json'
TRIPLE = 'x86_64-unknown-linux-gnu'
PLT32 = 4
COPIES = ('node115-xcopy-', 'node115-dcopy-')  # automatic copy entries; a compiled window replaces them
COPY_SHARDS = [ROOT / 'research/byte-windows/exact-copies.json', ROOT / 'research/byte-windows/exact-copies-differing-callees.json']
FLAGS = ['--edition=2024', '-O', '-C', 'overflow-checks=on', '-C', 'lto=thin', '-C', 'codegen-units=16', '-C', 'save-temps']
SELECT = [r'^<&T as core::fmt::Debug>::fmt']


class Image:
    def __init__(self, data):
        require(digest(data) == SHA, 'wrong target')
        self.data = data
        self.sections = [s for s in sections(data) if s['address'] and s['type'] != 8]
        self.ends = {r['start']: r['end'] for r in eh_frame_records(data)[1]}

    def at(self, address, size):
        for s in self.sections:
            if s['address'] <= address and address + size <= s['address'] + s['size']:
                start = s['offset'] + address - s['address']
                return self.data[start:start + size]
        return b''

    def body(self, start):
        return self.at(start, self.ends[start] - start)

    def operand(self, start, offset):
        return start + offset + 4 + struct.unpack('<i', self.at(start + offset, 4))[0]


def read_object(path):
    """Functions of one ELF object; each relocation resolved to ('bytes', hex), ('symbol', name) or ('data', None)."""
    data = path.read_bytes()
    table = sections(data)
    part = lambda s: b'' if s['type'] == 8 else data[s['offset']:s['offset'] + s['size']]
    by_name = {s['name']: s for s in table}
    strings, symbols = part(by_name['.strtab']), []
    for name, info, _, shndx, value, size in struct.iter_unpack('<IBBHQQ', part(by_name['.symtab'])):
        symbols.append((strings[name:strings.index(b'\0', name)].decode(), info & 15, shndx, value, size))
    relocations = {s['name'][5:]: list(struct.iter_unpack('<QQq', part(s))) for s in table if s['name'].startswith('.rela')}

    def referent(index, addend):
        name, kind, shndx, value, size = symbols[index]
        if not 0 < shndx < len(table) or kind == 2 or table[shndx]['name'].startswith('.text.'):
            return 'symbol', name or table[shndx]['name'][len('.text.'):]
        section, start = table[shndx], value + addend + 4
        size = size if size and addend == -4 else section['size'] - start
        if any(start <= r[0] < start + size for r in relocations.get(section['name'], [])):
            return 'data', None
        return 'bytes', part(section)[start:start + size].hex()

    out = []
    for name, kind, shndx, value, size in symbols:
        if kind != 2 or not name or not 0 < shndx < len(table):
            continue
        section, fields = table[shndx], []
        for at, info, addend in relocations.get(section['name'], []):
            if value <= at < value + size:
                fields.append(dict(offset=at - value, width=4, kind=info & 0xffffffff, addend=addend,
                                   refers=referent(info >> 32, addend)))
        out.append((name, part(section)[value:value + size], sorted(fields, key=lambda f: f['offset'])))
    return out


def demangle(names):
    text = subprocess.run(['c++filt'], input='\n'.join(names), capture_output=True, text=True, check=True).stdout
    return dict(zip(names, text.split('\n')))


def build(target):
    require(not target.exists() or not any(target.iterdir()), 'target must be a new or empty directory')
    target.mkdir(parents=True, exist_ok=True)
    for name in ('probe.rs', 'l1_map.rs'):
        (target / name).write_bytes((HERE / name).read_bytes())
    subprocess.run(['rustc', '+1.95.0', *FLAGS, '--out-dir', str(target), str(target / 'probe.rs')], check=True)
    found = dict()
    for path in sorted(target.glob('probe.probe.*.rcgu.o')):  # post-ThinLTO objects
        if path.read_bytes()[:4] != bytes([0x7f]) + b'ELF':
            continue
        for name, body, fields in read_object(path):
            found.setdefault(name, (body, fields))
    plain = demangle(sorted(found))
    return dict((n, (plain[n],) + found[n]) for n in found)


def refers(image, start, field):
    """True/False for a literal operand; None when the referent is only recorded."""
    kind, value = field['refers']
    if kind != 'bytes' or field['addend'] != -4:
        return None
    return image.at(image.operand(start, field['offset']), len(value) // 2).hex() == value


def callee_ok(image, start, field, sizes):
    """Direct call to a function of the same build: False unless it lands on a complete FDE start;
    'equal' or 'differs' compares that FDE's length with the compiled callee (recorded, not required)."""
    kind, name = field['refers']
    if field['kind'] != PLT32 or kind != 'symbol' or name not in sizes:
        return None
    dest = image.operand(start, field['offset'])
    if dest not in image.ends:
        return False
    return 'equal' if image.ends[dest] - dest == sizes[name] else 'differs'



def free_starts(image):
    spans = sorted((w['start'], w['end']) for w in load_registry(ROOT)['windows']
                   if w['target'] == 'node115' and not w['source']['path'].startswith(REL + '/')
                   and not w['id'].startswith(COPIES))
    out = collections.defaultdict(list)
    for s, e in image.ends.items():
        i = bisect.bisect_left(spans, (e,))
        if not any(end > s for _, end in spans[max(0, i - 64):i]):
            out[e - s].append(s)
    return out


def search(image, compiled):
    sizes = {n: len(b) for n, (_, b, _) in compiled.items()}
    by_size = free_starts(image)
    records = []
    for name in sorted(compiled, key=lambda n: (compiled[n][0], n)):
        plain, body, fields = compiled[name]
        if not any(re.search(p, plain) for p in SELECT):
            continue
        masked = {f['offset'] + i for f in fields for i in range(4)}
        fixed = [i for i in range(len(body)) if i not in masked]
        for start in by_size[len(body)]:
            target = image.body(start)
            if any(target[i] != body[i] for i in fixed):
                continue
            lit = [refers(image, start, f) for f in fields]
            calls = [callee_ok(image, start, f, sizes) for f in fields]
            if False in lit or False in calls:
                continue
            records.append(dict(start=start, end=start + len(body), symbol=name, name=plain,
                                checked_literals=lit.count(True), callee_extent_equal=calls.count('equal'), callee_extent_differs=calls.count('differs'),
                                callees=sorted({f['refers'][1]: image.operand(start, f['offset']) for f in fields
                                                if f['kind'] == PLT32 and f['refers'][0] == 'symbol'}.items()),
                                relocations=[{k: f[k] for k in ('offset', 'width', 'kind', 'addend')} for f in fields],
                                body=body))
    first = {}
    for r in records:  # several harness types can compile to one body; keep the first name per target start
        first.setdefault(r['start'], r)
    return sorted(first.values(), key=lambda r: r['start'])


def store(records):
    data, out = bytearray(), []
    for r in records:
        at = data.find(r['body'])
        if at < 0:
            at = len(data)
            data += r['body']
        r = dict(r, source_offset=at, source_body_sha256=digest(r['body']))
        del r['body']
        out.append(r)
    return out, bytes(data)


# Data operands of the compiled body point at anonymous constants of other objects; check them in #115 directly.
LITERALS = [(23, b'{'), (292, b'}'), (315, b'attempted to finish a map with a partial entry')]
LOCATION = (322, b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/core/src/fmt/builders.rs', 1201, 13)
GOT = (333, 0x1680e80)  # core::panicking::panic_fmt through a RELATIVE GOT slot


def relative(image):
    table = next(s for s in sections(image.data) if s['name'] == '.rela.dyn')
    rows = struct.iter_unpack('<QQq', image.data[table['offset']:table['offset'] + table['size']])
    return dict((at, addend) for at, info, addend in rows if info & 0xffffffff == 8)


def check_operands(image, start, relocs):
    offsets = [f['offset'] for f in relocs]
    count = 0
    for offset, text in LITERALS:
        require(offset in offsets and image.at(image.operand(start, offset), len(text)) == text, 'literal')
        count += 1
    offset, path, line, column = LOCATION
    where = image.operand(start, offset)
    slots = relative(image)
    file = slots.get(where)
    require(offset in offsets and file is not None and image.at(file, len(path)) == path, 'Location file')
    require(struct.unpack('<QII', image.at(where + 8, 16)) == (len(path), line, column), 'Location line and column')
    offset, function = GOT
    require(offset in offsets and slots.get(image.operand(start, offset)) == function, 'GOT slot')
    return count + 2


def measure(image, stored, data):
    total = collections.Counter()
    for r in stored:
        size = r['end'] - r['start']
        require(image.ends.get(r['start']) == r['end'], f"{r['start']:#x} is not a whole FDE")
        body, target = data[r['source_offset']:r['source_offset'] + size], image.body(r['start'])
        require(digest(body) == r['source_body_sha256'], 'source body')
        require(compare(body, target, r['relocations'])['relocation_qualified'], f"{r['start']:#x} differs outside relocations")
        total['functions'] += 1
        total['bytes'] += size
        total['raw_equal'] += sum(a == b for a, b in zip(body, target))
        total['checked_literals'] += r['checked_literals'] + check_operands(image, r['start'], r['relocations'])
        total['callee_extent_equal'] += r['callee_extent_equal']
        total['callee_extent_differs'] += r['callee_extent_differs']
        masked = {f['offset'] + i for f in r['relocations'] for i in range(4)}
        flip = bytearray(body)
        at = next(i for i in range(len(body) - 1, -1, -1) if i not in masked)
        flip[at] ^= 1
        require(not compare(bytes(flip), target, r['relocations'])['relocation_qualified'], 'corruption control')
        shifted = image.at(r['start'] + 1, size)
        require(not compare(body, shifted, r['relocations'])['relocation_qualified'], 'shift control')
        total['negative_controls_failed_as_expected'] += 2
    total['distinct_bodies'] = len({r['source_offset'] for r in stored})
    return dict(total)


def owner(r):
    return 'foundation', 'base/src/l1_map'


def label(image, r):
    return ('<&L1Map<K, V> as Debug>::fmt (blanket &T impl with the L1Map impl inlined, one extra deref): write {, DebugMap::entries over L1Map::iter mapped to (key, value) (VecDeque ring '
            'or BTreeMap), finish with the partial-entry check, 96-byte rows: 24-byte key, 72-byte value (layout representatives)')


def register(image, stored):
    shard = json.loads(SHARD.read_text(encoding="utf-8")) if SHARD.exists() else {'schema_version': 1, 'windows': []}
    shard['windows'] = [w for w in shard['windows'] if not w['source']['path'].startswith(REL + '/')]
    taken = set()  # extents another packet already registered from compiled source: keep theirs
    for path in sorted((ROOT / 'research/byte-windows').glob('*.json')):
        for w in json.loads(path.read_text(encoding="utf-8")).get('windows', []):
            if w.get('target') == 'node115' and not w['id'].startswith(COPIES) and not str((w.get('source') or {}).get('path', '')).startswith(REL + '/'):
                taken.add((w['start'], w['end']))
    seen, added = set(), []
    for index, r in enumerate(stored):
        if (r['start'], r['end']) in taken:
            print('already registered elsewhere, not registered here:', hex(r['start']))
            continue
        reuse = r['source_offset'] in seen
        seen.add(r['source_offset'])
        added.append(dict(
            id=f"node115-l1map-ref-debug-entries-{r['start']:x}", label=label(image, r), component=owner(r)[0], target='node115', start=r['start'], end=r['end'],
            target_body_sha256=digest(image.body(r['start'])),
            source=dict(path=f'{REL}/bodies.bin', encoding='binary', offset=r['source_offset'],
                        body_sha256=r['source_body_sha256']),
            source_kind='first-party clean-room rebuild (rustc 1.95.0)'
            + (' (reused for an additional target copy of the same compiled body)' if reuse else ''),
            boundary_basis='Complete #115 .text FDE; bytes outside relocation fields equal; '
                           'literal operands checked; direct calls land on FDE starts',
            evidence=f'{REL}/comparison.json',
            relocations=dict(path=f'{REL}/comparison.json', pointer=['records', index, 'relocations'])))
    shard['windows'] += added
    extents = {(w['start'], w['end']) for w in added}
    for path in COPY_SHARDS:
        copies = json.loads(path.read_text(encoding="utf-8"))
        kept = [w for w in copies['windows'] if not (w['id'].startswith(COPIES) and (w['start'], w['end']) in extents)]
        if len(kept) != len(copies['windows']):
            print('replaced copy entries in', path.relative_to(ROOT), len(copies['windows']) - len(kept))
            copies['windows'] = kept
            path.write_text(json.dumps(copies, separators=(',', ':'), ensure_ascii=False) + '\n', encoding="utf-8")
    SHARD.write_text(json.dumps(shard, separators=(',', ':'), ensure_ascii=False) + '\n', encoding="utf-8")
    return len(added), sum(w['end'] - w['start'] for w in added)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, metavar='DIR')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    image = Image(NODE.read_bytes())
    document, bodies = HERE / 'comparison.json', HERE / 'bodies.bin'
    if args.build:
        compiled = build(args.build)
        stored, data = store(search(image, compiled))
        print('compiled functions', len(compiled), 'matched FDEs', len(stored))
        if args.write:
            document.write_text(json.dumps(dict(target_sha256=SHA, records=stored), indent=1) + '\n', encoding="utf-8")
            bodies.write_bytes(data)
        else:
            old = json.loads(document.read_text(encoding="utf-8"))['records']
            require([(r['start'], r['source_body_sha256']) for r in old] ==
                    [(r['start'], r['source_body_sha256']) for r in stored], 'build differs from stored result')
            print('build reproduces the stored result')
    stored = json.loads(document.read_text(encoding="utf-8"))['records']
    print(json.dumps(measure(image, stored, bodies.read_bytes())))
    if args.write:
        print('registered functions, bytes:', *register(image, stored))


if __name__ == '__main__':
    main()
