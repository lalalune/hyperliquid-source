"""RE-010 #3912. Verify the buffered JSON order ID reader against node #115."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(HERE.parent / x) for x in (
    'RE-008-i3912-oid-or-cloid-rmp-421af50-115', 'RE-010-i3912-action-wire-closing-table')]
import verify as oid
import close
from unwind_compare_115 import require

START, END = 0x421ad40, 0x421af4f
ID = 'node115-action-wire-oid-or-cloid-json-421ad40'
SHARD = ROOT / 'research/byte-windows' / (HERE.name.lower() + '.json')
SPEC = dict(id=ID, start=START, end=END, symbol='OidOrCloid')
EQUAL = 'equal outside relocation fields'

MANIFEST_EXTERNAL = frozenset({
    '../RE-008-i3912-oid-or-cloid-rmp-421af50-115/verify.py',
    '../RE-008-i3912-oid-or-cloid-rmp-421af50-115/probe/src/jem_abi.rs',
    '../RE-008-i3912-oid-or-cloid-rmp-421af50-115/probe/src/lib.rs',
    '../RE-008-i3912-oid-or-cloid-rmp-421af50-115/probe/src/main.rs',
    '../RE-010-alt-action-deserializers/harness/Cargo.lock',
    '../RE-010-alt-action-deserializers/harness/Cargo.toml',
})


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    entries = manifest_entries((HERE / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(HERE).as_posix() for p in HERE.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    require(set(entries) - MANIFEST_EXTERNAL == files, 'manifest packet files')
    require(set(entries) & MANIFEST_EXTERNAL == MANIFEST_EXTERNAL,
            'manifest external files')
    for name, digest in entries.items():
        require(sha256((HERE / name).resolve().read_bytes()).hexdigest() == digest,
                f'manifest hash {name}')


def functions(folder):
    for path in sorted(folder.glob('*.rcgu.o')):
        raw = path.read_bytes()
        if raw[:4] == b'\x7fELF':
            for name, (body, fields) in oid.functions(raw).items():
                yield name, body, fields


def compile_records(directory, target):
    image = oid.Target()
    for variant, expected in [('derive', 525), ('mapped', 528), ('projected', 527)]:
        objs = list(functions(directory / variant))
        readers = [(n, b, r) for n, b, r in objs
                   if 'OidOrCloid' in n and 'deserialize' in n and len(b) > 380]
        lengths = sorted(len(b) for _, b, _ in readers)
        require(lengths == [489 if variant == 'projected' else 498, expected], variant)
        print(variant, 'reader lengths', lengths)
    name, body, fields = oid.pick(readers, SPEC, target)
    require('19ContentDeserializer' in name and '10serde_json' in name, 'JSON specialization')
    refs = oid.callee_bodies(image, objs, oid.operands(image, SPEC, fields))
    record = dict(**{k: SPEC[k] for k in ('id', 'start', 'end')}, symbol=name,
                  source_body_sha256=oid.sha(body), target_body_sha256=oid.sha(target),
                  relocations=[{k: f[k] for k in ('offset', 'width', 'type', 'addend')} for f in fields],
                  operands=refs)
    return body, record


def place(node, record, body):
    fields = record['relocations']
    refs = record['operands']
    ops = node.operands(START, END)
    require(len(ops) == 16 and sorted(ops) == [f['offset'] for f in fields], 'all outward operands')
    close.check_fields(node, START, fields, ops)
    bases = {}
    result = bytearray(body)
    for f, ref in zip(fields, refs, strict=True):
        at = f['offset']
        dest = ops[at][1]
        require(f['width'] == 4 and f['type'] in (2, 4, 9) and body[at:at+4] == bytes(4), 'RELA field')
        require(ref['offset'] == at and int(ref['target'], 16) == dest, 'destination')
        if f['type'] == 9:
            require(node.dynamic[dest] == (8, int(ref['slot_value'], 16)), 'relative GOT slot')
        if 'literal_bytes' in ref:
            require(dest == 0x7c93c2 and ref['literal_bytes'] == 58 and
                    oid.sha(node.body(dest, dest + 58)) == ref['literal_sha256'], 'message')
        if 'bytes' in ref:
            entry = int(ref.get('slot_value', ref['target']), 16)
            require(node.ends[entry] - entry == ref['bytes'], 'callee extent')
        # S + A - P, with the effective destination supplied by the node.
        base = dest - f['addend'] - 4
        require(bases.setdefault(ref['probe_symbol'], base) == base, 'symbol base')
        struct.pack_into('<i', result, at, base + f['addend'] - (START + at))
    return bytes(result)


def window(record):
    label = 'OidOrCloid buffered JSON reader, Oid then Cloid, ContentDeserializer<serde_json::Error>'
    common = dict(id=ID, label=label, component='action-wire', target='node115', start=START, end=END,
                  target_body_sha256=record['target_body_sha256'], source_kind='first-party clean-room rebuild',
                  evidence=str((HERE / 'records.json').relative_to(ROOT)))
    def src(name, sha):
        return dict(path=str((HERE / name).relative_to(ROOT)), encoding='binary', offset=0,
                    length=END-START, body_sha256=sha)
    prior = dict(**common, source=src('object.bin', record['source_body_sha256']),
                 boundary_basis='Whole #115 FDE. Rust 1.95.0 ThinLTO, MIR inlining off, explicit Oid projection. '
                                '463 fixed bytes and 16 object relocations.',
                 relocations=dict(path=common['evidence'], pointer=['records', 0, 'relocations']))
    return dict(**common, source=src('placed.bin', record['target_body_sha256']),
                boundary_basis='Complete #115 FDE with 16 displacements filled from decoded #115 destinations.',
                prior_candidate=prior)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--objects', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    require(not args.write or args.objects is not None, 'writing requires a rebuild')
    check_manifest()
    node = close.Node()
    require(oid.sha(node.data) == oid.SHA and node.ends[START] == END, 'target digest and FDE')
    print('Static node #115 Linux x86-64', oid.SHA)
    target = node.body(START, END)
    for va in (0x399ec30, 0x3a0f430):
        calls = [hex(va + k) for k, v in node.operands(va, node.ends[va]).items() if v == ('call', START)]
        require(len(calls) == 2, 'Modify reader callers')
        print(hex(va), 'call displacement addresses', *calls)
    if args.objects:
        body, record = compile_records(args.objects, target)
    else:
        body = (HERE / 'object.bin').read_bytes()
        record, = json.loads((HERE / 'records.json').read_bytes())['records']
    require((record['id'], record['start'], record['end']) == (ID, START, END), 'record identity')
    require(oid.sha(body) == record['source_body_sha256'] and oid.sha(target) == record['target_body_sha256'], 'hashes')
    fields = record['relocations']
    stats = oid.bp.compare(body, target, fields)
    require(stats['relocation_qualified'] and stats['relocation_bytes'] == 64, 'object')
    placed = place(node, record, body)
    require(placed == target, 'placement')
    refs = record['operands']
    require([o['offset'] for o in refs if o.get('callee_body') == EQUAL] ==
            [85, 157, 228, 278, 398, 431, 448, 509, 523], 'callee matches')
    require([o['offset'] for o in refs if o['probe_symbol'] == '_rjem_je_sdallocx' and
             o.get('callee_body') == 'differs (6 B in the probe)' and o['target'] == '0x64df4a0'] ==
            [129, 173, 322, 414, 494], 'allocator differences')
    require([o['offset'] for o in refs if o['probe_symbol'] == '_Unwind_Resume'] == [517], 'unwind import')
    require([o['offset'] for o in refs if 'literal_bytes' in o] == [421], 'literal coverage')
    masked = {i for f in fields for i in range(f['offset'], f['offset'] + 4)}
    for i in range(len(body)):
        bad = bytearray(body)
        bad[i] ^= 1
        require(oid.bp.compare(bytes(bad), target, fields)['relocation_qualified'] == (i in masked), 'mask')
        if i in masked:
            try:
                place(node, record, bad)
            except (AssertionError, ValueError):
                continue
            raise AssertionError('nonzero object displacement accepted')
    outputs = [(HERE / 'object.bin', body), (HERE / 'placed.bin', placed)]
    for path, data in [(HERE / 'records.json', dict(target_sha256=oid.SHA, records=[record])),
                       (SHARD, dict(schema_version=1, windows=[window(record)]))]:
        outputs.append((path, (json.dumps(data, indent=1) + '\n').encode()))
    for path, data in outputs:
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, path.name)
    require(close.code_state(node, window(record), START, END) == ('filled', 16, 0), 'registry')
    print('Object', stats['raw_equal_bytes'], 'raw equal, 463 fixed, 64 relocation bytes')
    print('Rejected 463 fixed-byte mutations and 64 nonzero RELA mutations')
    print('9 callee fields equal outside relocations, 5 allocator calls differ, 1 unwind import, 1 literal')
    print('PASS 527 bytes after 16 target-supplied displacements')


if __name__ == '__main__':
    main()
