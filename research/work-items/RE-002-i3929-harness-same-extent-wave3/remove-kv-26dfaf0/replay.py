"""Compare two isolated rust-alloc monomorphizations at node #115 0x26dfaf0."""
import hashlib
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

sys.path.insert(0, str(Path.cwd() / 'tools'))
from byte_progress import compare
from elf_index import sections
from fde_extents import eh_frame_records

WORK = Path('research/work-items')
WAVE = WORK / 'RE-002-i3929-harness-same-extent-wave3'
TREE = WORK / 'RE-002-node115-btree-tracking-layouts'
MAP = WORK / 'RE-002-node115-btree-map-remove-link'
CLONE = WORK / 'RE-002-node115-btree-clone-link'
START = 0x26dfaf0
NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def check(condition, what):
    if not condition:
        raise ValueError(what)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def pinned(path, digest):
    data = path.read_bytes()
    check(sha(data) == digest, path)
    return data


def objects(folder):
    """Whole STT_FUNC sections, their actual RELA records and panic payloads."""
    functions, data = {}, {}
    for path in sorted(folder.glob('probe.probe.*.rcgu.o')):
        with path.open('rb') as stream:
            elf = ELFFile(stream)
            check(elf['e_type'] == 'ET_REL' and elf['e_machine'] == 'EM_X86_64', path)
            table = elf.get_section_by_name('.symtab')
            for sym in table.iter_symbols():
                name = sym.name
                if not sym['st_size'] or not isinstance(sym['st_shndx'], int):
                    continue
                if '9remove_kv17h' in name or '18remove_kv_tracking17h' in name:
                    check(sym['st_info']['type'] == 'STT_FUNC' and '5btree' in name, name)
                    dest = functions
                elif name.startswith('anon.'):
                    dest = data
                else:
                    continue
                sec = elf.get_section(sym['st_shndx'])
                check(not sym['st_value'] and sym['st_size'] == sec['sh_size'], name)
                rels = elf.get_section_by_name('.rela' + sec.name)
                fields = []
                if rels:
                    check(rels['sh_info'] == sym['st_shndx'] and rels.is_RELA(), name)
                    for r in rels.iter_relocations():
                        symbol = table.get_symbol(r['r_info_sym'])
                        ref = symbol.name
                        if not ref:
                            check(symbol['st_info']['type'] == 'STT_SECTION', name)
                            ref = elf.get_section(symbol['st_shndx']).name
                        fields.append((r['r_offset'], r['r_info_type'], r['r_addend'], ref))
                check(name not in dest, name)
                dest[name] = sec.data(), sorted(fields)
    (name,) = [s for s in functions if '9remove_kv17h' in s and 'OccupiedEntry' in s]
    body, fields = functions[name]
    check(len(functions) == 2 and len(body) == 240 and fields[0][:3] == (40, 4, -4), name)
    tracker = fields[0][3]
    check('18remove_kv_tracking17h' in tracker, tracker)
    return body, fields, functions[tracker], data


def geometry(fields):
    return [dict(offset=i, kind=k, width=4, addend=a) for i, k, a, _ in fields]


def place(raw, start, fields, bindings):
    result = bytearray(raw)
    for offset, kind, addend, _ in fields:
        check(kind in (2, 4, 9) and addend == -4 and raw[offset:offset + 4] == bytes(4), offset)
        if offset in bindings:
            struct.pack_into('<i', result, offset, bindings[offset] + addend - start - offset)
    return bytes(result)


def payload(data, name):
    raw, refs = data[name]
    if not refs:
        check(raw == b'assertion failed: self.height > 0', name)
        return sha(raw)
    (pointer,) = refs
    check(pointer[:3] == (0, 1, 0) and raw[:8] == bytes(8), name)
    path, nested = data[pointer[3]]
    size, line, col = struct.unpack('<QII', raw[8:])
    check(not nested and path[size:] == b'\0', name)
    return f'{path[:size].decode()}:{line}:{col}'


def replay(folder):
    image = pinned(Path('artifacts/node/115/hl-node'), NODE)
    secs = sections(image)
    text, = [s for s in secs if s['name'] == '.text']
    fdes = eh_frame_records(image, secs)[1]

    def function(start, size, digest):
        fde, = [r for r in fdes if r['start'] == start]
        check(fde['end'] == start + size, hex(start))
        i = start - text['address']
        check(0 <= i <= text['size'] - size, start)
        raw = image[text['offset'] + i:text['offset'] + i + size]
        check(sha(raw) == digest, hex(start))
        return raw

    wave = json.loads(pinned(WAVE / 'census.json',
                             '9fd00a10d71ca2d9bfe4a0589d8fe7b19645be98e2ba803675f660a895699ae8'))
    row, = [r for r in wave['records'] if r['start'] == START]
    check(row['id'] == 'node115-i3929-hse3-26dfaf0' and not row['relocation_qualified'], row['id'])
    target = function(START, 240, row['target_body_sha256'])
    archive = pinned(WAVE / 'bodies.bin', '49bde577b926c9d01e93618c215151f39ba18bcd38e27ac061eb4397ed72f2ed')
    old, prior, (other, _), _ = objects(folder / 'previous')
    value, only, (sibling, _), _ = objects(folder / 'layout')
    body, fields, (child, calls), data = objects(folder / 'pair')
    check(sibling == child and geometry(only) == geometry(fields), 'single-drop control')
    check(sha(value) == 'b71fbca680b603183d8757d70faec399cf6e22767c37ca107fe3a46a37b97048',
          'single-drop candidate')
    failed = compare(value, target, geometry(only))
    check(failed['non_relocation_difference_offsets'] == [220] and value[220] == 0x48 and
          target[220] == 8 and '4drop17h' in only[-3][3], 'cleanup argument control')
    i = row['source_offset']
    check(old == archive[i:i + 240] and sha(old) == row['source_body_sha256'], 'previous body')
    check(len(other) == 909 and sha(other) ==
          'e3364d0eef68e8e006c116d478baac60ce8487d38122ca5fdcc926ffa3bffbf3', 'previous helper')
    check(sha(body) == '2f850d6c4de072f6d3f1015e9cecfef558f2cdd550b0130fb9855dcce43bf301', 'pair')
    check(geometry(prior) == geometry(fields) == row['relocations'], 'changed mask')
    before, after = (compare(b, target, geometry(fields)) for b in (old, body))
    check(before['non_relocation_difference_offsets'] == [115, 116] and
          before['raw_equal_bytes'] == row['raw_equal_bytes'] == 190, 'previous comparison')
    check(after['relocation_qualified'] and after['equal_non_relocation_bytes'] == 192, 'layout comparison')
    check([i for i in range(240) if old[i] != body[i]] == [115, 116], 'changed fields')
    for raw, offset in [(old, 0x4d0), (body, 0x2c0), (target, 0x2c0)]:
        check(raw[112:123] == bytes.fromhex('48 c7 82') + struct.pack('<II', offset, 0), 'parent store')

    # Decode the child ascent, the 64-byte stride and the second base. The
    # comparison below also checks the entire relocated tracking function.
    ascent = 0x1d60648 - 0x1d604d0
    check(child[ascent:ascent + 7] == bytes.fromhex('4d 8b b6') + struct.pack('<I', 11 * 64),
          'parent load')
    stride = 0x1d6065c - 0x1d604d0
    check(child[stride:stride + 11] == bytes.fromhex('4c 89 fa 48 c1 e2 06 4b 8d 0c ff'),
          'key and value strides')
    base = 0x1d606d9 - 0x1d604d0
    check(child[base:base + 9] == bytes.fromhex('41 0f 10 84 ce') + struct.pack('<I', 11 * 64 + 8),
          'second array')
    check(target[216:221] == bytes.fromhex('48 8d 7c 24 08'), 'pair cleanup operand')

    # Select the child by the compiler edge and the earlier independent
    # tracking decision. Never read the caller displacement to choose it.
    tracking = json.loads(pinned(TREE / 'linked-comparison.json',
                                 '26a3f996b0ff2c0fbb05f1d116834339bf8d1e11a9bce9ed566e8521417e6481'))
    candidates = [r for r in tracking['decisions'] if r['compiler_sha256'] == sha(child)]
    check(sorted(r['start'] for r in candidates) == [0x1d604d0, 0x4d36080], 'tracking candidates')
    # Reuse the earlier map removal packet's preceding 16 MiB rule.
    helper, = [r['start'] for r in candidates if 0 < START - r['start'] < 2**24]
    evidence = {}
    for decision in candidates:
        va = decision['start']
        check(decision['same_layout'] == [decision['prediction']], 'leaf prediction')
        check(decision['layout'] == {'length_field': 0x5e2, 'array_offsets': [0x2c8]}, 'tracking layout')
        check(geometry(calls) == sorted([{k: f[k] for k in ('offset', 'kind', 'width', 'addend')}
                                         for f in decision['fields'] + decision['shared']],
                                        key=lambda f: f['offset']), 'tracking fields')
        check(calls[0][3] == calls[2][3] and '14remove_leaf_kv17h' in calls[0][3]
              and calls[1][3] == calls[3][3] == 'memcpy', 'tracking symbols')
        child_refs = {r['offset']: decision['prediction'] for r in decision['fields']}
        child_refs.update({r['offset']: r['destination'] for r in decision['shared']})
        placed = place(child, va, calls, child_refs)
        check(placed == function(va, 925, decision['target_sha256']), 'child body')
        evidence[hex(va)] = dict(leaf=hex(decision['prediction']), placed_sha256=sha(placed))

    # Only disjoint witnesses within 64 KiB supply Location and literal
    # addresses. The earlier map report also lists this caller as a witness.
    maps = json.loads(pinned(MAP / 'linked-comparison.json',
                             '924f5ca6ed66e01ed42b5479d36d9d7c6e31dcd3f9f5756125c09e57a86357f3'))
    clones = json.loads(pinned(CLONE / 'linked-comparison.json',
                               '8a15d1c1ed32bfd31d350f0553c403513cc687585ad6453601951e42ba739ee3'))
    check(maps['target_sha256'] == clones['target_sha256'] == tracking['target_sha256'] == NODE, 'node')
    locations = {}
    nearby = sorted(int(k) for k in maps['witnesses'] if 0 < abs(int(k) - START) < 65536)
    check(len(nearby) == 20, 'witness count')
    for va in nearby:
        witness = maps['witnesses'][str(va)]
        check(witness['start'] == va, 'witness address')
        raw = function(va, witness['length'], witness['sha256'])
        check(va + len(raw) <= START or START + 240 <= va, 'overlap')
        for key, dest in witness['addresses'].items():
            site, = witness['loads'][key]
            check(raw[site:site+3] in (bytes.fromhex('48 8d 3d'), bytes.fromhex('48 8d 15')), 'lea')
            disp, = struct.unpack_from('<i', raw, site + 3)
            check(va + site + 7 + disp == dest == locations.setdefault(key, dest), 'witness disagreement')
        check(locations == witness['addresses'] and len(locations) == 3, 'payload set')

    bindings, labels = {}, {}
    for i, k, _, name in fields:
        if i == 222:
            check(name.count('probe..Value') == 2 and 'drop_in_place' in name, 'unresolved drop')
            continue
        if i == 40:
            dest, label = helper, 'remove_kv_tracking'
        elif k == 2:
            label = payload(data, name)
            dest = locations[label]
        else:
            label = name
            dest = clones['fixed_bindings'][name]
        bindings[i] = dest
        labels[i] = [label, hex(dest)]
    check(set(bindings) == {40, 59, 132, 151, 174, 180, 189, 196, 207, 230, 236}, 'placements')
    linked = place(body, START, fields, bindings)
    remaining = [r for r in row['relocations'] if r['offset'] == 222]
    result = compare(linked, target, remaining)
    check(result['equal_non_relocation_bytes'] == 236 and result['relocation_qualified']
          and result['raw_difference_offsets'] == [222, 223, 224, 225], 'unresolved call')
    check(target[221] == 0xe8 and START + 226 + struct.unpack_from('<i', target, 222)[0] == 0x26ad1e0,
          'observed cleanup edge')

    cleanup = function(0x26ad1e0, 115, 'dfcd9cfc1d7165a978137291ddade86a81430b76323b44ecb49d11f8e602dbfd')
    check(cleanup[5:9] == bytes.fromhex('4c 8b 77 68'), 'observed cleanup access')
    alternate = place(body, START, fields, {**bindings, 40: 0x4d36080})
    rejected = compare(alternate, target, remaining)
    check(rejected['non_relocation_difference_offsets'] == [40, 41, 42, 43], 'other cluster')

    # Perturb every predicted target independently, leaving the same four
    # unresolved bytes. Also retry the original field layout.
    controls = {}
    for i, dest in bindings.items():
        changed = place(body, START, fields, {**bindings, i: dest + 8})
        bad = compare(changed, target, remaining)['non_relocation_difference_offsets']
        check(bad == [i], 'undetected changed binding')
        controls[i] = bad
    old_layout = compare(place(old, START, prior, bindings), target, remaining)
    check(old_layout['non_relocation_difference_offsets'] == [115, 116], 'old field accepted')
    return dict(node_sha256=NODE, start=hex(START), end=hex(START + len(target)),
                target_sha256=sha(target), previous_sha256=sha(old), previous=before,
                single_drop_sha256=sha(value), single_drop=failed,
                pair_sha256=sha(body), pair=after, fields=geometry(fields),
                tracking_sha256=sha(child), tracking_placements=evidence,
                alternate_tracker=rejected,
                predictions=labels, unresolved=remaining, placed_sha256=sha(linked),
                partial=result, wrong_bindings=controls)


if __name__ == '__main__':
    print(json.dumps(replay(Path(sys.argv[1])), indent=2))
