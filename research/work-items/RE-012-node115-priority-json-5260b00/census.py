"""RE-012 #3927. Offline gossip configuration decoder comparison."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = ['tools', 'research/work-items/RE-002-node115-elf-json-struct-readers']
import byte_progress as bp
from fde_extents import eh_frame_records
import replay as readers
from replay import require

VA, END = 0x5260b00, 0x52615bd
WINDOW_PREFIX = 'node115-fp-i3927-priority-json-'
# In instruction order. Include the actual slots, before dynamic relocation.
BINDINGS = [
    0x5259050, 0x525c660, 0x64e08f8, 0x450480, 0x52590c0, 0x4dab910, 0x64df4a0,
    0x52489e0, 0x525f900, 0x525ca70, 0x525f900, 0x5259050, 0x525ca70, 0x4dab910,
    0x525a7b0, 0x525c020, 0x5259050, 0x64df4a0, 0x52489e0, 0x525a6f0, 0x525c020,
    0x64df4a0, 0x52489e0, 0x64df4a0, 0x5259050, 0x5259050, 0x64a44c8, 0x525a070,
    0x4effb80, 0x920456, 0x5616320, 0x43351a, 0x4fb3e30, 0x5259050, 0x92044f,
    0x5616320, 0x43351a, 0x4fb3e30, 0x5259050, 0x64a41c8, 0x64df520, 0x64a41c8,
    0x64df520, 0x64a4490, 0x64df848, 0x64a4478, 0x64df848, 0x64a4478, 0x64df520,
    0x64a4490, 0x64df520, 0x64df4a0, 0x63f0a50, 0x525b9b0, 0x525b9b0, 0x525b9b0,
    0x525b9b0, 0x64df4c0, 0x525c430, 0x63f0a50, 0x64df4c0,
]


def record(data, offset):
    return data[offset:offset + 4 + struct.unpack_from('<I', data, offset)[0]]


def extract(path):
    objects = readers.Objects(path / 'target/release/deps')
    rows = [m for m in objects.functions() if 'at_5260b00' in m['role']]
    root, = [m for m in rows if m['role'].startswith(readers.READER)]
    name, = [m for m in rows if m['role'] in readers.names_of(root)]
    require(len(root['body']) // 2 == END - VA, 'wrong decoder extent')
    return extract_object(objects, root, [name])


def extract_object(objects, root, helpers):
    (obj, sym), = [(f, s) for f in objects.files for s in f['symbols']
                if s['st_info']['type'] == 'STT_FUNC' and objects.role(f, s) == root['role']
                and s['st_size'] == len(root['body']) // 2]
    sec = sym['st_shndx']
    require(bytes.fromhex(root['body']) == objects.data(obj, sec), 'wrong symbol')
    relocs = []
    for off, rel in sorted(obj['relocs'][sec].items()):
        ref = obj['symbols'][rel['r_info_sym']]
        relocs.append(dict(offset=off, width=4, kind=rel['r_info_type'],
                           addend=rel['r_addend'], symbol=objects.name(obj, ref)))
    elf = obj['elf']
    lsda = elf.get_section_index('.gcc_except_table.' + sym.name)
    eh = elf.get_section_index('.eh_frame')
    offsets = {}
    for off, rel in obj['relocs'][eh].items():
        idx = obj['symbols'][rel['r_info_sym']]['st_shndx']
        if idx in (sec, lsda):
            require(idx not in offsets and rel['r_info_type'] == 2 and not rel['r_addend'], 'FDE reloc')
            offsets[idx] = off
    start = offsets[sec] - 8
    require(offsets[lsda] == start + 17, 'LSDA pointer')
    return dict(models=[dict(m, kind='first') for m in (root, *helpers)],
                relocations=relocs, symbol=sym.name, lsda=objects.data(obj, lsda).hex(),
                fde=record(objects.data(obj, eh), start).hex())


def qualified(code, model, start=VA, bindings=BINDINGS):
    if not readers.maps.same(model, code):
        return False
    for field, dest in zip(model['fields'], bindings, strict=True):
        offset = field['offset']
        if start + offset + 4 + struct.unpack_from('<i', code, offset)[0] != dest:
            return False
    return True


def check_types(image):
    """Follow both map forms to the same IPv4 key and usize expectation."""
    edges = [
        (0x4dabb59, 0x5975d60), (0x5975dfb, 0x5ab1510), (0x5975e96, 0x525a510),
        (0x4daba01, 0x599d880), (0x599d8ed, 0x525cf50), (0x525d069, 0x5ab1510),
        (0x525d0f7, 0x525a510), (0x5975f34, 0x4dacc40), (0x599d97f, 0x4dacc40),
    ]
    for site, va in edges:
        require(va in image.fdes and image.read(site, 5, '.text') ==
                b'\xe8' + struct.pack('<i', va - site - 5), 'map visitor edge')
    for site, op, dest in [
        (0x5ab1601, 0x15, 0x91b2f0), (0x525a619, 0x15, 0x64b3430),
        (0x525a63e, 0x15, 0x64a4038), (0x594263b, 0x35, 0x94518f),
    ]:
        require(image.read(site, 7, '.text') == bytes([0x48, 0x8d, op]) +
                struct.pack('<i', dest - site - 7), 'type reference')
    require(image.read(0x5ab160d, 5) == bytes.fromhex('b90c000000') and
            image.read(0x91b2f0, 12, '.rodata') == b'IPv4 address', 'key expectation')
    require(image.relative[0x64b3430 + 24] == image.relative[0x64a4038 + 24] == 0x5942630 and
            image.read(0x5942642, 5) == bytes.fromhex('ba05000000') and
            image.read(0x94518f, 5, '.rodata') == b'usize', 'index expectation')
    print('Object and sequence visitors share IPv4 address and usize readers')


def check_edges(image):
    """Replay retained helper comparisons without allocating their windows again."""
    helpers = []
    for va, shard in [
        (0x4dab910, 'foundation-small-map-json-wave4'),
        (0x525f900, 'dep-vendored-crates-01'),
        (0x525b9b0, 'foundation-alt-serde-json-seq-tuples-w2'),
        (0x525c430, 'foundation-upper-l1map-drop-variants'),
    ]:
        doc = json.loads(Path('research/byte-windows', shard + '.json').read_bytes())
        row, = [r for r in doc['windows'] if r['start'] == va and r['target'] == 'node115']
        require(va in BINDINGS and image.fdes[va] == row['end'], 'helper FDE')
        ref = row['source']
        src = Path(ref['path']).read_bytes()[ref['offset']:ref['offset'] + ref['length']]
        target = image.read(va, row['end'] - va, '.text')
        require(bp.digest(src) == ref['body_sha256'] and bp.digest(target) == row['target_body_sha256'],
                'helper hashes')
        fields = json.loads(Path(row['relocations']['path']).read_bytes())
        for key in row['relocations']['pointer']:
            fields = fields[key]
        comp = bp.compare(src, target, fields)
        require(comp['relocation_qualified'] or src == target, 'helper residual')
        print(hex(va), comp['raw_equal_bytes'], '/', len(src), 'raw,', len(fields), 'fields')
        helpers.append(dict(id=row['id'], start=va, end=row['end'], source=bp.digest(src),
                            target=bp.digest(target), raw=comp['raw_equal_bytes'], fields=len(fields)))
    return helpers


def check(source):
    image = readers.Image()
    require(bp.digest(image.data) == readers.SHA, 'wrong node')
    check_types(image)
    code = image.read(VA, END - VA, '.text')
    require(image.read(0x5257cfb, 5, '.text') == b'\xe8' + struct.pack('<i', VA - 0x5257d00),
            'from_trait call')
    root, name = source['models']
    body = bytes.fromhex(root['body'])
    for field, row in zip(root['fields'], source['relocations'], strict=True):
        require(row['addend'] == field['addend'] == -4 and row['offset'] == field['offset']
                and row['kind'] == field['kind'] and row['width'] == 4, 'object relocation')
    require(qualified(code, root), 'operand binding')
    proof = readers.replay([root, name])
    del proof['models']
    result, = proof['records']
    require(result['start'] == VA and result['title'] == 'struct NodeGossipPriorityConfig',
            'visitor identity')
    require(image.relative[0x64a44c8 + 24] == 0x5a2f3f0, 'visitor slot')
    comp = bp.compare(body, code, source['relocations'])
    require(comp['relocation_qualified'], 'unmasked mismatch')
    cies, frames = eh_frame_records(image.data)
    frame, = [f for f in frames if f['start'] < END and f['end'] > VA]
    require((frame['start'], frame['end']) == (VA, END), 'FDE extent')
    slot = cies[frame['cie']]['personality_slot']
    require(slot == 0x64efa28 and image.relative[slot] == 0x5cad7b0, 'personality')
    native = record(image.read(frame['fde'], 128), 0)
    fde = bytes.fromhex(source['fde'])
    require(fde[:4] == native[:4] and fde[12:17] == native[12:17] and fde[21:] == native[21:],
            'FDE instructions')
    require(len(source['lsda']) == 344 and image.read(frame['lsda'], 172).hex() == source['lsda'],
            'LSDA bytes')
    for i in range(len(code)):
        changed = bytearray(code)
        changed[i] ^= 1
        require(not qualified(changed, root), 'mutation at ' + hex(i))
    require(not qualified(code[:-1], root) and not qualified(code + b'\0', root), 'extent controls')
    print(readers.SHA, result)
    print(len(BINDINGS), 'operands bound, CFI and 172 LSDA bytes equal')
    print(len(code), 'mutations rejected, 2 length changes rejected')
    return dict(source=source, helpers=check_edges(image), frame=frame, target_fde=native.hex(), target_sha256=bp.digest(code),
                source_sha256=bp.digest(body), comparison=comp, proof=proof,
                destinations=list(map(hex, BINDINGS)))


KEY = 0x5ab1510
KEY_DEST = [
    0x5259050, 0x525da90, 0x525d5b0, 0x91b2f0, 0x525f3f0, 0x525a6a0,
    0x64a41e0, 0x64a4058, 0x64e0900, 0x64ba850, 0x64df520, 0x64bae40,
    0x64df848, 0x64bae40, 0x64df520, 0x5a4bf10, 0x63f0a50, 0x64df4c0,
]


def extract_key(path):
    objects = readers.Objects(path / 'target/release/deps')
    rows = list(objects.functions())
    root, = [m for m in rows if m['role'] == 'read_key']
    roles = [f['role'] for f in root['fields'] if 'variant_seed' in f.get('role', '')
             or 'deserialize_str::' in f.get('role', '')]
    helpers = []
    for role in roles:
        match, = [m for m in rows if m['role'] == role]
        helpers.append(match)
    return extract_object(objects, root, helpers)


def check_key(source):
    image = readers.Image()
    root, unit, variant, ip = source['models']
    for model, va in zip((root, unit, variant, ip), (KEY, 0x525da90, 0x525d5b0, 0x525f3f0)):
        code = image.read(va, image.fdes[va] - va, '.text')
        require(readers.match(model, code, va, image) is not None, 'key reader or helper')
        print(hex(va), len(code), 'bytes,', len(model['fields']), 'fields')
    require(image.read(0x93a200, 2, '.rodata') == b'Ip' and
            image.relative[0x64b7cb8] == 0x93a200, 'Ip name')
    for field, row in zip(root['fields'], source['relocations'], strict=True):
        require(row['addend'] == field['addend'] == -4 and row['offset'] == field['offset']
                and row['kind'] == field['kind'] and row['width'] == 4, 'key relocation')
    code = image.read(KEY, 589, '.text')
    body = bytes.fromhex(root['body'])
    comp = bp.compare(body, code, source['relocations'])
    require(comp['relocation_qualified'] and qualified(code, root, KEY, KEY_DEST), 'key bindings')
    cies, frames = eh_frame_records(image.data)
    frame, = [f for f in frames if f['start'] < KEY + 589 and f['end'] > KEY]
    require((frame['start'], frame['end']) == (KEY, KEY + 589), 'key extent')
    require(cies[frame['cie']]['personality_slot'] == 0x64efa28, 'key personality')
    native = record(image.read(frame['fde'], 128), 0)
    fde = bytes.fromhex(source['fde'])
    # This object FDE ends with four extra DW_CFA_nop bytes.
    require(len(fde) == 76 and len(native) == 72 and fde[12:17] == native[12:17]
            and fde[21:] == native[21:] + bytes(4), 'key CFI')
    lsda = bytes.fromhex(source['lsda'])
    require(lsda and image.read(frame['lsda'], len(lsda)) == lsda, 'key LSDA')
    for i in range(len(code)):
        bad = bytearray(code)
        bad[i] ^= 1
        require(not qualified(bad, root, KEY, KEY_DEST), 'key mutation')
    for bad in [code[:-1], code + b'\0']:
        require(not qualified(bad, root, KEY, KEY_DEST), 'key extent control')
    print('589 key flips and 2 extent changes rejected, LSDA', len(lsda), 'raw', comp['raw_equal_bytes'])
    return dict(source=source, frame=frame, target_fde=native.hex(), target_sha256=bp.digest(code),
                source_sha256=bp.digest(body), comparison=comp, destinations=list(map(hex, KEY_DEST)))


PAIR = 0x525cf50
PAIR_DEST = [
    0x525ca70, 0x5259050, 0x525ca70, KEY, 0x525ca70, 0x525a7b0, 0x525a510,
    0x4effb80, 0x64a40e8, 0x4eff9e0, 0x64a40e8, 0x4eff9e0, 0x64a40e8, 0x525a070,
    0x525c020, 0x64df4a0, 0x64a41c8, 0x64df520, 0x64a4220, 0x64df848, 0x64a4220,
    0x64df520, 0x64df4a0, 0x63f0a50, 0x525b4d0, 0x525b4d0, 0x63f0a50, 0x64df4c0,
]


def extract_pair(path):
    objects = readers.Objects(path / 'target/release/deps')
    root, = [m for m in objects.functions()
             if 'next_element_seed::<PhantomData<(Key, usize)>>' in m['role']]
    return extract_object(objects, root, [])


def check_pair(source):
    image = readers.Image()
    model, = source['models']
    code = image.read(PAIR, 777, '.text')
    require(qualified(code, model, PAIR, PAIR_DEST), 'pair binding')
    require(readers.match(model, code, PAIR, image) is not None, 'pair constants')
    for field, row in zip(model['fields'], source['relocations'], strict=True):
        require(row['addend'] == field['addend'] == -4 and row['offset'] == field['offset']
                and row['kind'] == field['kind'] and row['width'] == 4, 'pair relocation')
    native = record(image.read(0x1338558, 128), 0)
    fde = bytes.fromhex(source['fde'])
    require(image.fdes[PAIR] == PAIR + 777 and native[12:17] == fde[12:17]
            and native[21:] == fde[21:] and native[:4] == fde[:4], 'pair FDE')
    require(image.read(0x39c480, 64).hex() == source['lsda'], 'pair LSDA')
    for i in range(len(code)):
        bad = bytearray(code)
        bad[i] ^= 1
        require(not qualified(bad, model, PAIR, PAIR_DEST), 'pair mutation')
    for bad in [code[:-1], code + b'\0']:
        require(not qualified(bad, model, PAIR, PAIR_DEST), 'pair extent control')
    body = bytes.fromhex(model['body'])
    comp = bp.compare(body, code, source['relocations'])
    require(comp['relocation_qualified'], 'pair comparison')
    print('Pair', comp['raw_equal_bytes'], 'raw of 777, 28 bound, 777 flips and two lengths rejected')
    return dict(source=source, target_sha256=bp.digest(code), source_sha256=bp.digest(body),
                target_fde=native.hex(), comparison=comp, destinations=list(map(hex, PAIR_DEST)))


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(Path.cwd()).as_posix()
    body, evidence = prefix + '/bodies.bin', prefix + '/census.json'
    r, key = records
    require(r['comparison']['relocation_qualified'] and key['comparison']['relocation_qualified'], 'comparison')
    window = dict(
        id=WINDOW_PREFIX + '5260b00', label='Gossip priority JSON struct reader (0x5260b00)',
        component='node-runtime', target='node115', start=VA, end=END,
        target_body_sha256=r['target_sha256'], source_kind='first-party clean-room rebuild',
        boundary_basis='Direct call, visitor identity, unique FDE, complete STT_FUNC and LSDA',
        evidence=evidence, relocations=dict(path=evidence, pointer=['records', 0, 'source', 'relocations']),
        source=dict(path=body, encoding='binary', offset=0, length=END-VA, body_sha256=r['source_sha256']))
    key_window = dict(window, id=WINDOW_PREFIX + '5ab1510', start=KEY, end=KEY + 589,
                      label='Gossip priority Ip variant reader (0x5ab1510)',
                      target_body_sha256=key['target_sha256'],
                      boundary_basis='Object and pair callers, complete STT_FUNC, unique FDE and LSDA',
                      relocations=dict(path=evidence, pointer=['records', 1, 'source', 'relocations']),
                      source=dict(path=body, encoding='binary', offset=END - VA, length=589,
                                  body_sha256=key['source_sha256']))
    return dict(windows=[window, key_window], evidence_sha256={body: bodies_sha, evidence: census_sha})


def check_map_builds(paths):
    """No additional window. Same body as the registered layout-only map probe."""
    image = readers.Image()
    models = []
    for path in paths:
        objects = readers.Objects(path / 'target/release/deps')
        rows = list(objects.functions())
        model, = [r for r in rows if r['role'] == 'm_priority']
        models.append(model)
        for method, addr in [('visit_map', 0x5975d60), ('visit_seq', 0x599d880)]:
            probe, = [r for r in rows if 'MapVisitor<Ipv4Addr, usize>' in r['role']
                      and f'>::{method}::<' in r['role']]
            print(method, len(probe['body']) // 2, 'probe,', image.fdes[addr] - addr, 'target')
    require(len({p.resolve() for p in paths}) == 2 and models[0] == models[1], 'map build drift')
    addr = 0x4dab910
    body = bytes.fromhex(model['body'])
    require(bp.digest(body) == '5b5ca58b59b3a005ef655ff53a0363aec2a1fc7d27ecffe5c677e8bcae2246d8',
            'different from registered SmallMap model')
    code = image.read(addr, image.fdes[addr] - addr, '.text')
    edges = readers.match(model, code, addr, image)
    require(edges is not None, 'typed map comparison')
    for method, dest in [('visit_map', 0x5975d60), ('visit_seq', 0x599d880)]:
        require(any('MapVisitor<Ipv4Addr, usize>' in role and f'>::{method}::<' in role and va == dest
                    for role, va in edges), 'typed visitor binding')
    comp = bp.compare(body, code, model['fields'])
    require(comp['relocation_qualified'], 'map residual')
    print('SmallMap<Ipv4Addr, usize>', bp.digest(body), comp['raw_equal_bytes'], 'raw of', len(body),
          'outside', len(body) - 4 * len(model['fields']))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('builds', nargs='*', type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--maps', nargs=2, type=Path)
    parser.add_argument('--keys', nargs=2, type=Path)
    parser.add_argument('--pairs', nargs=2, type=Path)
    args = parser.parse_args()
    require(bool(args.builds) == bool(args.pairs), 'supply both pair builds')
    require(bool(args.builds) == bool(args.keys), 'supply both key builds')
    if args.maps:
        check_map_builds(args.maps)
    path, binary = HERE / 'census.json', HERE / 'bodies.bin'
    if args.builds:
        pair = extract_pair(args.pairs[0])
        require(args.pairs[0].resolve() != args.pairs[1].resolve() and
                extract_pair(args.pairs[1]) == pair, 'pair build drift')
        key = extract_key(args.keys[0])
        require(args.keys[0].resolve() != args.keys[1].resolve() and
                extract_key(args.keys[1]) == key, 'key build drift')
        source = extract(args.builds[0])
        for build in args.builds[1:]:
            require(source == extract(build), 'build drift')
    else:
        pair = json.loads(path.read_text())['pair']['source']
        source, key = [r['source'] for r in json.loads(path.read_text())['records']]
    row = check(source)
    report = json.dumps(dict(target_sha256=readers.SHA, records=[row, check_key(key)], pair=check_pair(pair)), indent=2) + '\n'
    body = bytes.fromhex(source['models'][0]['body'] + key['models'][0]['body'])
    if args.write:
        require(len({p.resolve() for p in args.builds}) == 2, 'two builds required')
        path.write_text(report)
        binary.write_bytes(body)
    require(path.read_text() == report and binary.read_bytes() == body, 'export drift')


if __name__ == '__main__':
    main()
