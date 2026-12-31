"""Compare node #115 heartbeat setup with the Rust static library object."""
import argparse
import json
import runpy
import struct
from pathlib import Path
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ITEMS = Path('research/work-items')
base = runpy.run_path(str(ITEMS / 'RE-008-i3926-heartbeat-pair-5a71d90/census.py'))
uw, require, digest, destination = (base[k] for k in ('uw', 'require', 'digest', 'destination'))
WINDOW_PREFIX = 'node115-re008-heartbeat-setup-'
VA = 0x5a71ee0
# Object field offset, ELF relocation kind, target, symbolic or data check.
EDGES = [
    (0x1c, 9, 0x64e0990, 'Utc3now'),
    (0x3c, 9, 0x64e0f78, 'overflowing_add_signed'),
    (0xb4, 9, 0x64e0aa0, 'add_days'),
    (0xe3, 2, 0x4679d0, 'bytes'),
    (0x15f, 2, 0x93b1d7, 'bytes'),
    (0x172, 9, 0x64e0f98, 'daily'),
    (0x179, 9, 0x64e0918, 'HOME'),
    (0x198, 2, 0x59dbfb0, 'StringNt'),
    (0x1a7, 2, 0x453aa0, 'bytes'),
    (0x1b6, 2, 0x5616320, 'Display'),
    (0x1c5, 2, 0x64b89c0, 'data'),
    (0x1dc, 2, 0x43ec01, 'bytes'),
    (0x1f2, 9, 0x64df6e8, 'format_inner'),
    (0x221, 2, 0x64b8d08, 'data'),
    (0x236, 4, 0x57d1dc0, 'ctor5track'),
    (0x2d7, 9, 0x64df508, 'memcpy'),
    (0x343, 9, 0x64e87c0, 'populate'),
    (0x359, 9, 0x64df508, 'memcpy'),
    (0x38c, 2, 0x64b8050, 'data'),
    (0x393, 2, 0x64b8038, 'data'),
    (0x3a6, 9, 0x64df9f0, 'Once4call'),
    (0x3bb, 4, 0x5a53da0, 'ctor..Tracker'),
    (0x3d2, 4, 0x5a4d200, 'ctor..Writer'),
    (0x3dc, 4, 0x5a40290, 'ctor..Writer'),
    (0x3e6, 4, 0x5a432b0, 'L1Map'),
    (0x3f0, 4, 0x5a43dc0, 'L1Map'),
    (0x3fa, 4, 0x5a40830, 'L1Map'),
    (0x402, 4, 0x63f0a50, '_Unwind_Resume'),
    (0x408, 9, 0x64df4c0, 'panic_in_cleanup'),
]
SLOTS = {0x64e0990: 0x1629690, 0x64e0f78: 0x162a9a0, 0x64e0aa0: 0x16290d0,
         0x64e0f98: 0x1546700, 0x64e0918: 0x64f06c0, 0x64df6e8: 0x141e3a0,
         0x64e87c0: 0x5a71aa0, 0x64df9f0: 0x5c87d50, 0x64df4c0: 0x1680cab}


def nested(file, node, im):
    # Inspect the relocations of each PC32 data referent, before linking.
    callbacks = {}
    with file.open('rb') as stream:
        elf = ELFFile(stream)
        rel = elf.get_section_by_name('.rela.text.setup')
        sym = elf.get_section(rel['sh_link'])

        def referent(r):
            entry = sym.get_symbol(r['r_info_sym'])
            return elf.get_section(entry['st_shndx']), entry['st_value'] + r['r_addend']

        for off, kind, dest, label in EDGES:
            if label != 'data':
                continue
            field, = [r for r in rel.iter_relocations() if r['r_offset'] == off]
            sec, pos = referent(field)
            require(pos == -4, 'symbol offset')
            buf = sec.data()
            pointers = list(elf.get_section_by_name('.rela'+sec.name).iter_relocations())
            require(all(r['r_info_type'] == 1 for r in pointers), 'absolute data references')
            if off == 0x38c:
                require(len(buf) == 40 and buf == im.at(dest, 40), 'vtable header')
                for r, offset, target in zip(pointers, [24, 32], [0x5a353a0, 0x5a2c040], strict=True):
                    section, start = referent(r)
                    require(r['r_offset'] == offset and start == 0 and 'once' in section.name.lower()
                            and node.slots[dest+offset] == hex(target), 'Once callback')
                    callbacks[section.name.removeprefix('.text.')] = target
                    print('Once callback', offset, section.name, hex(target))
                continue
            ptr, = pointers
            require(ptr['r_offset'] == 0, 'data pointer')
            section, start = referent(ptr)
            length, = struct.unpack_from('<Q', buf, 8)
            text = section.data()[start:start+length]
            if off == 0x1c5:
                require(buf == im.at(dest, 16) and node.slots[dest] == '0x93af6e'
                        and text == im.at(0x93af6e, length) == b'heartbeat_jailing_config', 'config')
                print('config', text, buf.hex())
            else:
                local = (text.decode(), *struct.unpack_from('<II', buf, 16))
                original = base['location'](node, dest)
                if off == 0x393:
                    require(local == original, 'Once location')
                else:
                    require(local[0].endswith('ctor.rs') and original ==
                            ('node/src/consensus/heartbeat_tracker.rs', 59, 39), 'owner')
                print('location', hex(dest), original, 'probe', Path(local[0]).name, local[1:])
    return callbacks


def helpers(path, fields, callbacks, node, im):
    # Bind actual symbols from setup and its vtable, including the two
    # similar callbacks. This diagnostic adds no registry rows.
    wanted = dict(callbacks)
    for (_, (_, name)), (_, typ, va, label) in zip(fields, EDGES, strict=True):
        if (typ == 4 and label != '_Unwind_Resume') or label in ('StringNt', 'Display'):
            wanted[name] = va
    require(len(wanted) == 11, 'helper count')
    found = {}
    for file in sorted(path.glob('ctor.ctor*.rcgu.o')):
        for name, raw, rels in base['read_object'](file)[0]:
            if name not in wanted:
                continue
            va = wanted[name]
            require(va not in found, name)
            found[va] = (file, name, raw, rels)
    require(set(found) == set(wanted.values()), 'helper symbols')
    for va, (file, name, raw, rels) in sorted(found.items()):
        target = im.body(va)
        if va not in (0x59dbfb0, 0x5616320, 0x5a353a0, 0x5a2c040):
            require(len(raw) != len(target), 'reassess helper extent')
            print('unequal helper', hex(va), name, len(raw), len(target), digest(raw), digest(target))
            continue
        obj = uw.Object(file.read_bytes())
        (extent,) = [(s, p, z) for names, s, p, z in obj.functions() if name in names]
        sec, pos, n = extent
        require(n == len(raw) and not uw.differences(obj.frame(sec,pos), node.frame(va)), 'helper frame')
        score = base['compare'](raw, target, [r for r, _ in rels])
        require(score['relocation_qualified'], score)
        print('helper', hex(va), name, digest(raw), digest(target), score)
        if len(raw) == 102:
            expected = [(86, 2, 0x64b80a0, 'data', 0x44e31f),
                        (92, 9, 0x64df830, 'unwrap_failed', 0x1680c10),
                        (98, 9, 0x64dffd0, 'panic_poisoned', 0x5c9d1a0)]
        else:
            expected = [(n-4, 9, 0x64df720, 'Formatter3pad', 0x167fa70)]
        for (rel, (category, symbol)), (off, typ, dest, marker, slot) in zip(rels, expected, strict=True):
            require(rel == dict(offset=off, width=4, kind=typ, addend=-4), rel)
            require(destination(target, va, off) == dest and node.slots[dest] == hex(slot), dest)
            require(category == 'data' if typ == 2 else marker in symbol, marker)
            print('helper field', off, hex(dest), hex(slot), symbol or base['location'](node, dest))


def extract(path):
    result, = [(f, b, r) for f in path.glob('ctor.ctor*.rcgu.o')
               for name, b, r in base['read_object'](f)[0] if name == 'setup']
    return result


def check(path):
    print('RE-008 #3926 node115', base['SHA'])
    node = uw.load_target()
    im = base['Image'](node.data)
    target = im.body(VA)
    require(im.ends[VA] == 0x5a722ec and im.ends[0x2e1b6b0] == 0x2e1da0e, 'FDEs')
    require(im.at(0x2e1babd, 2) == b'\xff\x15' and im.operand(0x2e1babd, 2) == 0x64e87c8
            and node.slots[0x64e87c8] == hex(VA), 'setup caller')
    print('caller 0x2e1baad', im.at(0x2e1baad, 22).hex())
    base['check_resume'](node, 0x63f0a50)
    dyn = list(node._symtab('.dynsym', '.dynstr'))
    sec = node.secs['.rela.dyn']
    data = node.data[sec['offset']:sec['offset']+sec['size']]
    entry, = [(info, add) for at, info, add in struct.iter_unpack('<QQq', data) if at == 0x64df508]
    info, add = entry
    require(info & 0xffffffff == 6 and add == 0 and dyn[info >> 32][0] == 'memcpy', 'GLOB_DAT')
    for slot, dest in SLOTS.items():
        require(node.slots[slot] == hex(dest), slot)
        print('slot', hex(slot), hex(dest))
    file, raw, fields = extract(path/'matched')
    callbacks = nested(file, node, im)
    helpers(path / "matched", fields, callbacks, node, im)
    obj = uw.Object(file.read_bytes())
    (extent,) = [(s, p, z) for names, s, p, z in obj.functions() if 'setup' in names]
    sec, pos, n = extent
    frame = node.frame(VA)
    require(n == frame['range'] == len(raw) == len(target) == 1036, 'extent')
    require(not uw.differences(obj.frame(sec, pos), frame), 'frame')
    print('frame', digest(frame['cie']), frame['cfa'].hex(), frame['lsda'].hex(), frame['sites'])
    rels = [r for r, _ in fields]
    score = base['compare'](raw, target, rels)
    require(score['relocation_qualified'] and score['non_relocation_bytes'] == 920, score)
    print('object', digest(raw), 'target', digest(target), score)
    placed = bytearray(raw)
    mask = {}
    for (rel, (kind, ref)), (off, typ, dest, marker) in zip(fields, EDGES, strict=True):
        require(rel == dict(offset=off, width=4, kind=typ, addend=-4), rel)
        require(destination(target, VA, off) == dest and raw[off:off+4] == bytes(4), off)
        if marker == 'bytes':
            size = {0xe3:12, 0x15f:21, 0x1a7:16, 0x1dc:34}[off]
            require(kind == marker and bytes.fromhex(ref) == im.at(dest, size), off)
        elif marker == 'data':
            require(kind == marker, off)
        else:
            require(kind == 'symbol' and marker in ref, ref)
        print(hex(off), typ, hex(dest), kind, ref)
        struct.pack_into('<i', placed, off, dest-VA-off-4)
        mask.update({i:(off,dest) for i in range(off,off+4)})
    require(placed == target, 'placement')
    for i in range(n):
        bad = bytearray(placed)
        bad[i] ^= 1
        accepted = base['compare'](bad, target, rels)['relocation_qualified']
        require(accepted == (i in mask), i)
        if accepted:
            off, dest = mask[i]
            require(destination(bad, VA, off) != dest, i)
    for bad in [raw[:-1], raw+b'\0']:
        try:
            base['compare'](bad, target, rels)
        except ValueError:
            continue
        raise ValueError('extent control')
    print('placed', digest(placed), '920 code and 116 destination mutations, short and long rejected')
    _, wrong, other = extract(path/'control')
    require([r for r, _ in other] == rels, 'control fields')
    negative = base['compare'](wrong, target, rels)
    require(negative['non_relocation_difference_offsets'] == [49] and
            raw[49] == 180 and wrong[49] == 181, negative)
    print('181 seconds', digest(wrong), negative['non_relocation_difference_offsets'])
    row = dict(start=VA, end=VA+n, symbol='setup', target_body_sha256=digest(target),
               source_offset=0, source_body_sha256=digest(raw), relocations=rels, comparison=score,
               edges=EDGES, cie_sha256=digest(frame['cie']), cfa=frame['cfa'].hex(),
               lsda=frame['lsda'].hex(), sites=frame['sites'])
    return raw, dict(target_sha256=base['SHA'], records=[row], slots={hex(k):hex(v) for k,v in SLOTS.items()},
                     seconds_control=negative)


def build_delta(records, bodies_sha, census_sha):
    packet = HERE.relative_to(HERE.parents[2]).as_posix()
    path, report = packet + '/bodies.bin', packet + '/census.json'
    row, = records
    require(row['start'] == VA and row['end'] == VA + 1036 and
            row['source_body_sha256'] == bodies_sha and row['comparison']['relocation_qualified'], 'record')
    window = dict(id=WINDOW_PREFIX+format(VA, 'x'), component='consensus', target='node115',
                  label='Heartbeat tracker construction and deadline', start=VA, end=row['end'],
                  target_body_sha256=row['target_body_sha256'], source_kind='Rust 1.95.0 ThinLTO',
                  source=dict(path=path, encoding='binary', offset=0, body_sha256=bodies_sha),
                  boundary_basis='Complete #115 .text FDE and Rust STT_FUNC', evidence=report,
                  relocations=dict(path=report, pointer=['records', 0, 'relocations']))
    return dict(windows=[window], evidence_sha256={path: bodies_sha, report: census_sha})


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('directory', type=Path)
    parser.add_argument('--record', action='store_true')
    args = parser.parse_args()
    body, report = check(args.directory)
    for name, data in [('bodies.bin', body), ('census.json', (json.dumps(report, indent=2, sort_keys=True)+'\n').encode())]:
        print(name, digest(data))
        if args.record:
            (HERE/name).write_bytes(data)
        else:
            require((HERE/name).read_bytes() == data, name)
