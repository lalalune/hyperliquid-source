"""RE-012. Compare the complete #115 native IP pool constructor, bindings and exits."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-012-node115-registry-keys'))
from replay import (SHA256, Object, Units, compare, displacement, image, require, row,
                    select, sha, stable, summarize)
from abci_greeting_115 import eh_frame_records, parse_lsda, sections

POOL = 0x47710e0
TABLE = 0x6496578
SITES = 0x64965a8
MAX_PERMITS = (1 << 61) - 1
DESTS = [
    0x64df480, 0x47735c0, 0x43be6f, 0x64df6e8, 0x64df480, 0x64df508, 0x6496560,
    0x64e1078, 0x476f480, 0x438af2, 0x64df6e8, 0x4592b0, 0x64e1020, 0x64df508,
    0x64df480, 0x64df508, SITES, SITES+16, 0x64df4a0, TABLE, 0x64df508,
    0x459b18, 0x64df6c8, 0x44080e, 0x64c5c68, 0x64df6b8, 0x64df490, 0x64df490,
    0x64df498, 0x4770730, 0x64df4a0, 0x4770650, 0x64df4a0, 0x64e1088, 0x47702e0,
    0x64df4a0, 0x64e21f8, 0x63f0a50, 0x64df4c0, 0x64df4c0,
]
GOT = {
    0x64df480: ('_rjem_malloc', 0x6355830), 0x64df4a0: ('_rjem_sdallocx', 0x635de30),
    0x64df6e8: ('12format_inner', 0x141e3a0), 0x64e1078: ('6LockId3new', 0x154c700),
    0x64e1020: ('8Observer3new', 0x1548bb0), 0x64df6c8: ('7Display3fmt', 0x1689420),
    0x64df6b8: ('9panic_fmt', 0x1680e80), 0x64df490: ('18handle_alloc_error', 0x141e251),
    0x64df498: ('7raw_vec12handle_error', 0x141e264),
    0x64e1088: ('lock_id..LockId$u20$as$u20$core..ops..drop..Drop', 0x15516f0),
    0x64e21f8: ('9drop_slow', 0x5ce88c0), 0x64df4c0: ('16panic_in_cleanup', 0x1680cab),
}
LOCAL = {
    0x47735c0: (2, 'Display$GT$3fmt'), 0x476f480: (2, '7Display3fmt'),
    0x4770730: (4, 'ip_semaphore..Registry$GT$'), 0x4770650: (4, 'observer..Observer$GT$'),
    0x47702e0: (4, 'RawMutex$C$ip_admission..ip_semaphore..Registry'),
}
LITERALS = {
    0x43be6f: b'\xc0\r_ip_semaphore\0', 0x438af2: b'\x0fprofiled_mutex/\xc0\x0c/acquire_all\0',
    0x4592b0: struct.pack('<d', 1.0), 0x459b18: struct.pack('<Q', MAX_PERMITS),
    0x44080e: b'8a semaphore may not have more than MAX_PERMITS permits (\xc0\x01)\0',
}


class PoolUnits(Units):
    def __init__(self, directory):
        self.group, self.all, self.binary = [], {}, 'ip_admission'
        for path in sorted(directory.glob('ip_admission.*.o')):
            obj = Object(path)
            if path.name.startswith('ip_admission.ip_admission.'):
                self.group.append(obj)
            for name, sec, value, size, tag in obj.symbols:
                if name and sec:
                    self.all.setdefault(name, []).append((obj, sec, value, size, tag))


def data_reference(im, units, owner, symbol, dest, found):
    obj, sec, pos = units.data(owner, symbol)
    data = obj.data[sec][pos:]
    if dest in LITERALS:
        literal = LITERALS[dest]
        require(data[:len(literal)] == im.read(dest, len(literal)) == literal, 'literal')
        return dict(literal=literal.hex())
    require(not pos, 'interior aggregate')
    refs = list(obj.rela(sec))
    if dest == TABLE:
        require(data == im.read(dest, 48) == struct.pack('<6Q', 0, 24, 8, 0, 0, 0), 'capture')
        expect = [(0, 0x4770550, 'drop_in_place'), (24, 0x476fee0, 'vtable.shim'),
                  (32, 0x4771660, 'Profile7compute28'), (40, 0x4771660, 'Profile7compute28')]
        slots = []
        for (off, kind, add, sym), (index, pc, name) in zip(refs, expect, strict=True):
            child = units.func(obj, sym)
            require((off, kind, add) == (index, 1, 0) and im.relative()[dest+off] == pc
                    and name in child[1] and found.setdefault(pc, child) == child, 'method')
            slots.append(dict(offset=off, target=pc, symbol=stable(child[1])))
        return dict(raw=data.hex(), slots=slots)
    (off, kind, add, sym), = refs
    require((off, kind) == (0, 1), 'absolute data relocation')
    block, section, start = units.data(obj, sym)
    raw = block.data[section][start+add:]
    if dest in (SITES, SITES+16):
        empty = im.relative()[SITES]
        require(data == im.read(SITES, 32) == bytes(32) and empty == 0x450150 and
                raw[:16] == im.read(empty, 16) == b'\xff'*16, 'empty control group')
        return dict(raw=data.hex(), controls=empty)
    zero, length, line, column = struct.unpack('<QQII', data)
    source = raw[:length].decode()
    path, ln, col = im.location(dest, im.relative())
    require(not zero and (line, column) == (ln, col), 'caller line and column')
    if dest == 0x6496560:
        require(path == source == 'net_utils/src/ip_semaphore.rs' and (ln, col) == (28, 35)
                and data == im.read(dest, 24), 'lock registration')
    else:
        suffix = 'src/sync/batch_semaphore.rs'
        require(dest == 0x64c5c68 and (ln, col) == (141, 9) and path.endswith('/tokio/'+suffix)
                and source.endswith('/tokio-1.52.3/'+suffix), 'Tokio capacity guard')
        source = 'tokio-1.52.3/'+suffix
    return dict(target_path=path, source_path=source, line=line, column=column, raw_equal=path == source)


def destination(code, off, expected):
    require(displacement(POOL, code, off) == expected, f'redirected field {off}')


def bind(im, units, fn, code, rel, dest, found):
    off, kind, add, symbol = rel
    name = stable(symbol[0])
    destination(code, off, dest)
    require(add == (12 if dest == SITES+16 else -4), 'field addend')
    details = dict(offset=off, operand=dest, symbol=name)
    if dest == 0x64df508:
        require(kind == 9 and name == im.imports[dest] == 'memcpy', 'copy import')
    elif dest == 0x63f0a50:
        stub = im.read(dest, 6)
        slot = displacement(dest, stub, 2)
        require(kind == 4 and stub[:2] == b'\xff\x25' and
                name == im.imports[slot] == '_Unwind_Resume', 'cleanup import')
        details.update(slot=slot)
    elif dest in LOCAL or dest in GOT:
        if dest in GOT:
            fragment, pc = GOT[dest]
            require(kind == 9 and im.relative()[dest] == pc, 'indirect call')
        else:
            want, fragment = LOCAL[dest]
            require(kind == want, 'direct call or adapter')
            pc = dest
        require(fragment in name, 'callee')
        details.update(target=im.exact_fde(pc))
        if not fragment.startswith('_rjem_'):
            child = units.child(fn, off, fragment)
            require(found.setdefault(pc, child) == child, 'repeated callee')
    else:
        require(kind == 2, 'data reference')
        details.update(data_reference(im, units, fn[0], symbol, dest, found))
    return details


def unwind(im, fn):
    secs = sections(im.blob)
    fde, = (r for r in eh_frame_records(im.blob, secs)[1] if r['start'] == POOL)
    section = '.gcc_except_table.'+fn[1]
    data = fn[0].data[section]
    require(not list(fn[0].rela(section)) and fde['end'] == POOL+1402 and
            len(data) == 84 and data == im.read(fde['lsda'], 84), 'exception table')
    expected = [(0xc0, 0xdd, 0x4c8), (0xdd, 0x184, None), (0x184, 0x1a1, 0x4d7),
                (0x1bd, 0x1da, 0x4c0), (0x1f7, 0x214, 0x4b3), (0x214, 0x491, None),
                (0x491, 0x4a1, 0x4df), (0x4a3, 0x4b1, 0x4d7), (0x4cb, 0x4d5, 0x56e),
                (0x4fa, 0x539, 0x574), (0x55b, 0x566, 0x56e), (0x566, 0x57a, None)]
    rows = []
    for entry, (lo, hi, landing) in zip(parse_lsda(im.blob, secs, fde), expected, strict=True):
        require((entry['start'], entry['end'], entry['landing'], entry['action']) ==
                (POOL+lo, POOL+hi, landing and POOL+landing, int(landing in (0x56e, 0x574))),
                'protected range')
        rows.append(dict(entry, raw=entry['raw'].hex()))
    return dict(address=fde['lsda'], raw=data.hex(), entries=rows)


def controls(fn, info):
    target = bytes.fromhex(info['target'])
    fields = info['relocations']
    mask = set()
    for field, expected in zip(fields, DESTS, strict=True):
        off = field['offset']
        mask.update(range(off, off+4))
        bad = bytearray(target)
        bad[off] ^= 1
        require(compare(fn[3], bytes(bad), fields)['relocation_qualified'], 'masked field')
        try:
            destination(bad, off, expected)
        except ValueError:
            continue
        raise ValueError('redirect accepted')
    for off in set(range(len(target))) - mask:
        bad = bytearray(target)
        bad[off] ^= 1
        require(compare(fn[3], bytes(bad), fields)['non_relocation_difference_offsets'] == [off],
                'instruction mutation')
    return dict(redirects=len(fields), unmasked=len(target)-len(mask))


def run(exact, control, integrated):
    im = image()
    u = PoolUnits(exact)
    fn = select(u.group, '4Pool3new', POOL)
    root = row(im, u, POOL, fn, 0)
    require(root['source_size'] == 1402 and root['comparison']['relocation_qualified'], 'pool body')
    target = bytes.fromhex(root['target'])
    helpers = {}
    root['bindings'] = [bind(im, u, fn, target, rel, dest, helpers)
                        for rel, dest in zip(fn[0].rela(fn[2]), DESTS, strict=True)]
    result = dict(target_sha256=SHA256, records=[root], unwind=unwind(im, fn),
                  controls=controls(fn, root), summary=summarize([root['comparison']]),
                  supporting=[], unmatched=[], variants=[])
    bodies = [fn[3]]

    def add(group, owner, pc, child):
        info = row(im, owner, pc, child, sum(map(len, bodies)))
        bodies.append(child[3])
        result[group].append(info)
        return info

    for pc, child in helpers.items():
        if pc in (0x154c700, 0x1548bb0, 0x15516f0):
            require(add('unmatched', u, pc, child)['comparison'] is None, 'review shared helper')
        else:
            r = add('supporting', u, pc, child)
            require(r['comparison']['relocation_qualified'], f'supporting function {pc:#x}')
    expected = set(LOCAL) | {0x4770550, 0x476fee0, 0x4771660}
    expected.update(pc for fragment, pc in GOT.values() if not fragment.startswith('_rjem_'))
    require(set(helpers) == expected and len(result['unmatched']) == 3, 'helper set')

    other = PoolUnits(control)
    first = select(other.group, '4Pool3new', POOL)
    neg = add('variants', other, POOL, first)
    # Only the stack displacements change. They remain ordinary unmasked bytes.
    offsets = [173, 188, 211, 368, 376, 384, 407, 426, 441, 456, 464, 478,
               491, 499, 1106, 1121, 1143]
    require(neg['relocations'] == root['relocations'] and
            neg['comparison']['non_relocation_difference_offsets'] ==
            [o+d for o in offsets for d in (0, 1)], 'earlier binding')
    for off in offsets:
        before, after = (struct.unpack_from('<I', f[3], off)[0] for f in (first, fn))
        require(abs(before-after) == 608, 'observer stack slots')
    same = Units(integrated, 'ip-admission')
    symbol, = (name for name in same.all if '4Pool3new' in name and not name.startswith('.'))
    linked = same.func(None, (symbol, '', 0, 0, 2))
    variant = add('variants', same, POOL, linked)
    require(variant['comparison'] is None and len(linked[3]) == 1398 and
            linked[3][526] == 0xe8 and fn[3][526:528] == b'\xff\x15' and
            linked[3][1073:1080] == fn[3][1077:1084] == b'\x48\x81\xc4\x68\x08\0\0'
            and fn[3][1074:1077] == b'\x4c\x89\xf0', 'integrated call and result')
    same.child(linked, 527, '8Observer3new')
    return result, '\n'.join(code.hex() for code in bodies)+'\n'


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for label in ('exact', 'control', 'integrated'):
        parser.add_argument(label, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    results, raw = run(args.exact, args.control, args.integrated)
    for file, content in [('records.json', json.dumps(results, indent=2)+'\n'), ('rebuilt.hex', raw)]:
        if args.write:
            (HERE/file).write_text(content)
        else:
            require((HERE/file).read_text() == content, file+' differs')
    print(SHA256, results['summary'])
    print('Protected ranges', len(results['unwind']['entries']), 'controls', results['controls'])
    for label in ('records', 'supporting', 'unmatched', 'variants'):
        for r in results[label]:
            print(label, hex(r['start']), r['end']-r['start'], r['source_size'],
                  (r['comparison'] or {}).get('equal_non_relocation_bytes', 'extent mismatch'))
