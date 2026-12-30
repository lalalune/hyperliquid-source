"""RE-008 #3926. Compare complete compiled functions with node #115 outside their relocation fields.

check.py BUILD_DIRECTORY [--record | --register]
"""
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as uw
import vaults_registry_i3925 as registry

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
NODE = ROOT / 'artifacts/node/115/hl-node'
# address: (build, symbol pattern, label, dependency)
TARGETS = {
    0x57e71b0: ('high', r'^snapshot$', 'Stakes, active signers, round and flag of the validator state', None),
    0x24b7700: ('low', r'^snapshot$', 'Stakes, active signers, round and flag of the validator state', None),
    0x5b8df90: ('high', r'Vec.*spec_from_iter\.\.SpecFromIter.*from_iter', 'Vec of 20-byte addresses absent from a set', 'rust-alloc'),
    0x5b8b830: ('high', r'Vec.*spec_from_iter_nested.*from_iter', 'Vec of 20-byte addresses other than one address', 'rust-alloc'),
}


def require(ok, message):
    if not ok:
        raise SystemExit(f'check failed: {message}')


def digest(data):
    return hashlib.sha256(data).hexdigest()


class Node:
    """The captured ELF: complete FDEs, loadable bytes, GOT slots and the registered windows."""
    def __init__(self):
        data = NODE.read_bytes()
        require(digest(data) == SHA, 'target digest')
        self.unwind = uw.load_target()
        with NODE.open('rb') as f:
            elf = ELFFile(f)
            self.loads = [(s['p_vaddr'], data[s['p_offset']:s['p_offset'] + s['p_filesz']])
                          for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD']
            self.slots = {}
            for name in ('.rela.dyn', '.rela.plt'):
                table = elf.get_section_by_name(name)
                symbols = elf.get_section(table['sh_link'])
                for r in table.iter_relocations():
                    self.slots[r['r_offset']] = (r['r_addend'] if r['r_info_type'] == 8
                                                 else symbols.get_symbol(r['r_info_sym']).name)
        self.ends = {}
        for line in (ROOT / 'work/index/node-115-fde.tsv').read_text(encoding="utf-8").splitlines():
            if line.startswith('0x'):
                start, end = line.split('\t')[:2]
                self.ends[int(start, 16)] = int(end, 16)
        self.windows = {w['start']: w['id'] for w in registry.load()['windows'] if w['target'] == 'node115'}

    def read(self, va, size):
        for base, data in self.loads:
            if base <= va and va + size <= base + len(data):
                return data[va - base:va - base + size]
        raise SystemExit(f'unmapped {va:#x}')

    def body(self, va):
        return self.read(va, self.ends[va] - va)


def locations(elf, table, relocations):
    """Panic locations of an object by symbol: path, line and column."""
    out = {}
    for s in table.iter_symbols():
        if s['st_info']['type'] != 'STT_OBJECT' or s['st_size'] != 24 or s['st_shndx'] not in relocations:
            continue
        rows = [r for r in relocations[s['st_shndx']].iter_relocations() if r['r_offset'] == s['st_value']]
        data = elf.get_section(s['st_shndx']).data()[s['st_value']:s['st_value'] + 24]
        _, size, line, column = struct.unpack('<QQII', data)
        if len(rows) == 1 and size < 300:
            to = table.get_symbol(rows[0]['r_info_sym'])
            at = to['st_value'] + rows[0]['r_addend']
            path = elf.get_section(to['st_shndx']).data()[at:at + size]
            out[s.name] = (path, line, column)
    return out


class Build:
    """Final ThinLTO objects of one build."""
    def __init__(self, directory):
        self.functions, self.locations = {}, {}
        for path in sorted(directory.glob('*.rcgu.o')):
            if 'no-opt' in path.name:
                continue
            raw = path.read_bytes()
            unwind = uw.Object(raw)
            with path.open('rb') as f:
                elf = ELFFile(f)
                table = elf.get_section_by_name('.symtab')
                relocations = {s['sh_info']: s for s in elf.iter_sections() if s['sh_type'] == 'SHT_RELA'}
                self.locations.update(locations(elf, table, relocations))
                for s in table.iter_symbols():
                    shndx = s['st_shndx']
                    if s['st_info']['type'] != 'STT_FUNC' or not isinstance(shndx, int):
                        continue
                    at, size, fields = s['st_value'], s['st_size'], []
                    for r in relocations[shndx].iter_relocations() if shndx in relocations else ():
                        if at <= r['r_offset'] < at + size:
                            to = table.get_symbol(r['r_info_sym'])
                            fields.append(dict(offset=r['r_offset'] - at, width=4, kind=r['r_info_type'],
                                               addend=r['r_addend'],
                                               symbol=to.name or elf.get_section(to['st_shndx']).name))
                    self.functions[s.name] = dict(body=elf.get_section(shndx).data()[at:at + size], fields=fields,
                                                  unwind=unwind, section=shndx, at=at)


def outside(fields, size):
    masked = {f['offset'] + i for f in fields for i in range(4)}
    return [i for i in range(size) if i not in masked]


def same(function, body):
    mine = function['body']
    return len(mine) == len(body) and all(mine[i] == body[i] for i in outside(function['fields'], len(mine)))


def describe(node, build, start, field, body):
    """Destination of one field in the node, and what the build puts there."""
    value, = struct.unpack_from('<i', body, field['offset'])
    to = start + field['offset'] + value - field['addend']
    mine = build.functions.get(re.sub(r'^\.text\.', '', field['symbol']))
    if field['kind'] in (9, 41, 42):
        there = node.slots[to]
        if isinstance(there, str):
            require(there == field['symbol'], f'import {there}')
            return to, f'{to:#x} imports {there}'
        field = dict(field, to=there)
        note = f'{to:#x} holds {there:#x} {node.windows.get(there, "")}'
        to_function = there
    elif field['symbol'] in build.locations:
        _, size, line, column = struct.unpack('<QQII', node.read(to, 24))
        there = (node.read(node.slots[to], size), line, column)
        require(there == build.locations[field['symbol']], f'panic location {there}')
        return to, f'{to:#x} is {there[0].decode()}:{line}:{column}, as in the build'
    elif to not in node.ends:
        stub = node.read(to, 6)
        require(stub[:2] == b'\xff\x25', f'stub {to:#x}')
        there = node.slots[to + 6 + struct.unpack('<i', stub[2:])[0]]
        require(there == field['symbol'], f'import {there}')
        return to, f'{to:#x} jumps to import {there}'
    else:
        note, to_function = f'{to:#x} {node.windows.get(to, "")}', to
    if mine and to_function in node.ends:
        target = node.body(to_function)
        verdict = ('equal outside fields' if same(mine, target) else
                   f'{len(mine["body"])} against {len(target)} bytes')
        note += f', same-build callee {verdict}'
    return to, note


def compare(node, build, start, pattern):
    names = [n for n in build.functions if re.search(pattern, n) and same(build.functions[n], node.body(start))]
    require(len(names) == 1, f'one function for {start:#x}: {names}')
    function, target = build.functions[names[0]], node.body(start)
    size, free = len(target), outside(function['fields'], len(target))
    hits = [a for a, end in node.ends.items() if end - a == size and same(function, node.body(a))]
    require(hits == [start], f'other places {[hex(a) for a in hits]}')
    unwind = uw.cause(function['unwind'].frame(function['section'], function['at']), node.unwind.frame(start))
    require(unwind == 'equal', f'unwind {unwind}')
    raw = sum(a == b for a, b in zip(function['body'], target))
    print(f'{start:#x} {size} bytes, raw {raw}, outside fields {len(free)}/{len(free)}, unwind {unwind}')
    print('  ', names[0])
    fields = []
    for f in sorted(function['fields'], key=lambda f: f['offset']):
        to, note = describe(node, build, start, f, target)
        print(f'   +{f["offset"]:#x} kind {f["kind"]} {f["symbol"][:90]} -> {note}')
        fields.append(dict(f, destination=to))
    for i in free:
        bad = target[:i] + bytes([target[i] ^ 1]) + target[i + 1:]
        require(not same(function, bad), 'changed byte')
    return function['body'], dict(start=start, end=start + size, symbol=names[0], raw_equal=raw, outside=len(free),
                                  target_body_sha256=digest(target), source_body_sha256=digest(function['body']), relocations=fields)


def controls(node, builds):
    """The two snapshots share a source and differ only in state offsets."""
    for kind, start in (('high', 0x24b7700), ('low', 0x57e71b0)):
        function, target = builds[kind].functions['snapshot'], node.body(start)
        delta = [i for i in outside(function['fields'], len(target)) if function['body'][i] != target[i]]
        require(delta and not same(function, target), 'swapped offsets')
        print(f'control {kind} snapshot against {start:#x} rejected at', len(delta), 'bytes')


def rows(here, targets, records, component, shard, register, kind):
    out = []
    for i, r in enumerate(records):
        label, dependency = targets[r['start']][2:4]
        size = r['end'] - r['start']
        row = dict(id=f'node115-{kind}-{r["start"]:x}', target='node115', component=component,
                   label=f'{label} ({r["start"]:#x})', start=r['start'], end=r['end'], target_body_sha256=r['target_body_sha256'],
                   source=dict(path=f'{here}/bodies.bin', encoding='binary', offset=r['source_offset'], length=size,
                               body_sha256=r['source_body_sha256']),
                   source_kind='Independent Rust 1.95.0 layout model, ThinLTO',
                   boundary_basis='Complete #115 FDE and STT_FUNC with equal unwind record',
                   evidence=f'{here}/records.json',
                   relocations=dict(path=f'{here}/records.json', pointer=['records', i, 'relocations']))
        if dependency:
            row['dependency'] = dependency
        out.append(row)
    if register:
        registry.upsert_windows(out, shard=shard, evidence={
            f'{here}/{n}': digest((ROOT / here / n).read_bytes()) for n in ('bodies.bin', 'records.json')})
    known = json.loads((ROOT / shard).read_text(encoding="utf-8"))['windows']
    return all(row in known for row in out)


def run(here, targets, extra, component='consensus', shard='research/byte-windows/fp-consensus.json', kind='i3926'):
    directory = Path(sys.argv[1])
    node = Node()
    builds = {k: Build(directory / k) for k in sorted({t[0] for t in targets.values()})}
    pool, records = b'', []
    for start, (build, pattern, *_) in targets.items():
        body, record = compare(node, builds[build], start, pattern)
        record['source_offset'] = len(pool)
        pool += body
        records.append(record)
    extra(node, builds)
    data = (json.dumps(dict(target_sha256=SHA, records=records), indent=1) + '\n').encode()
    for name, content in (('bodies.bin', pool), ('records.json', data)):
        if '--record' in sys.argv:
            (ROOT / here / name).write_bytes(content)
        require((ROOT / here / name).read_bytes() == content, f'stored {name}')
    registered = rows(here, targets, records, component, shard, '--register' in sys.argv, kind)
    require(registered or '--record' in sys.argv, 'registered windows')


if __name__ == '__main__':
    run(Path(__file__).resolve().parent.relative_to(ROOT), TARGETS, controls)
