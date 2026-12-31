"""RE-005 #3912. Recover the owned MessagePack namedOutcomes collection writer."""
import argparse
import tempfile
import subprocess
import struct
import json
from pathlib import Path
import sys

from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
REL = 'research/work-items/RE-005-i3912-named-outcomes'
WINDOW_PREFIX = 'node115-aw-named-outcomes-'
BASE = ROOT/'research/work-items'
sys.path.insert(0, str(BASE/'RE-005-i3912-settlement-iterator'))
sys.path.insert(0, str(ROOT/'tools'))
from byte_windows_io import replace_windows
import register_census_delta
from census import R, frame, operands
from byte_progress import require, compare, digest, load_registry

PARENT, WRITE, END = 0x50cad30, 0x52f9a30, 0x5306d60
ARRAY, STR, UINT, MARKER = 0x57cee80, 0x57cf5d0, 0x57cfd20, 0x57d0b20
RESERVE, GROW = 0x5963a10, 0x5963650
FREE, MALLOC, COPY = 0x64df4a0, 0x64df480, 0x64df508
PANIC, ERROR, RESUME = 0x64df520, 0x64df498, 0x63f0a50
LOCATION = 0x64a46c8
SLOTS = {FREE: (0x635de30, '_rjem_sdallocx'), MALLOC: (0x6355830, '_rjem_malloc'),
         COPY: ('memcpy', 'memcpy'), PANIC: (0x1681da0, 'panic_const_add_overflow'),
         ERROR: (0x141e264, 'handle_error'), 0x64df580: (0x635a790, '_rjem_rallocx'),
         0x64df588: (0x635a7a0, '_rjem_realloc'), 0x64df590: (0x63577f0, '_rjem_mallocx')}
TEXT = {0x91c19d: 'meAndDescription', 0x91c193: 'questionNameAndDescription',
        0x91c1ad: 'fallbackNameAndDescription', 0x91c1c7: 'namedOutcomes',
        0x935e60: 'UnvalidatedCollection', 0x9205d5: 'expected tuple'}
ROLES = {PARENT: 'pairs5write', WRITE: 'serialize_newtype_struct', END: 'SerializeSeq$GT$3end',
         STR: 'write_str', ARRAY: 'write_array_len', UINT: 'write_uint', MARKER: 'to_u8',
         RESERVE: 'do_reserve_and_handle', GROW: 'finish_grow', RESUME: '_Unwind_Resume'}
FIELDS = {
    PARENT: [UINT, 0x91c19d, 0x91c193, STR, STR, 0x91c1ad, STR, ARRAY, STR, STR,
             0x91c1c7, STR, 0x935e60, WRITE] + [RESERVE]*6,
    WRITE: [ARRAY, STR, STR, FREE, MALLOC, STR, STR, RESERVE, 0x9205d5, STR, STR, STR, STR,
            RESERVE, RESERVE, END, RESERVE, LOCATION, PANIC, ERROR, FREE, RESUME],
    END: [ARRAY, COPY, FREE, FREE, RESERVE, FREE, RESUME],
    ARRAY: [MARKER] + [RESERVE]*3,
    STR: [COPY] + [RESERVE]*8,
    UINT: [RESERVE]*9,
    MARKER: [],
    RESERVE: [ERROR, GROW, ERROR],
    GROW: [0x64df580, 0x64df588, 0x64df590, MALLOC],
}


def dynamic():
    with R.NODE.open('rb') as f:
        obj = ELFFile(f)
        table = obj.get_section_by_name('.rela.dyn')
        symbols = obj.get_section(table['sh_link'])
        return {r['r_offset']: r['r_addend'] if r['r_info_type'] == 8 else symbols.get_symbol(r['r_info_sym']).name
                for r in table.iter_relocations() if r['r_info_type'] in (6, 8)}


def extract(folder):
    return {n: (p, b, f) for p in sorted(folder.glob('pairs.*.o')) for n, b, f in R.read_object(p)[0]}


def parent(fs):
    name, = [n for n, (_, _, refs) in fs.items()
             if any(k == 'bytes' and x == b'namedOutcomes'.hex() for _, (k, x) in refs)]
    return name


def location(obj, sym, im, rel):
    sec = obj.get_section(sym['st_shndx'])
    ref, = obj.get_section_by_name('.rela' + sec.name).iter_relocations()
    require(sym['st_value'] == 0 and (ref['r_offset'], ref['r_info_type'], ref['r_addend']) == (0, 1, 0),
            'location reference')
    path = obj.get_section_by_name('.symtab').get_symbol(ref['r_info_sym'])
    n, line, col = struct.unpack('<QII', sec.data()[8:])
    data = obj.get_section(path['st_shndx']).data()[path['st_value']:][:n]
    length, y, x = struct.unpack('<QII', im.at(LOCATION+8, 16))
    require(len(data) == n and data.endswith(b'/src/encode.rs') and
            im.at(rel[LOCATION], length).endswith(b'/rmp-serde/src/encode.rs') and
            (line, col) == (y, x) == (525, 17), 'checked add')
    return dict(source_length=n, target_length=length, line=line, column=col)


def measure(folder, im, rel):
    fs = extract(folder)
    names = {PARENT: parent(fs)}
    rows = {}
    for va, destinations in FIELDS.items():
        name = names[va]
        path, body, refs = fs[name]
        masks = [m for m, _ in refs]
        require(ROLES[va] in name and len(body) == im.ends[va]-va, 'FDE or symbol')
        stats = compare(body, im.body(va), masks)
        require(stats['relocation_qualified'], 'fixed bytes')
        edges = []
        with path.open('rb') as f:
            obj = ELFFile(f)
            if not masks:
                sym, = obj.get_section_by_name('.symtab').get_symbol_by_name(name)
                sec = obj.get_section(sym['st_shndx'])
                require(sym['st_info']['type'] == 'STT_FUNC' and sym['st_value'] == 0 and
                        sym['st_size'] == sec.data_size == len(body) and
                        obj.get_section_by_name('.rela' + sec.name) is None, 'leaf')
            raw = operands(obj, name) if masks else []
            require([m for m, _ in raw] == masks, 'STT_FUNC')
            for (m, (kind, value)), (_, symbol), dest in zip(refs, raw, destinations, strict=True):
                off = m['offset']
                rk = 9 if dest in SLOTS else 2 if dest in TEXT or dest == LOCATION else 4
                add = 6 if dest == 0x91c19d else -4
                require(m == dict(offset=off, kind=rk, width=4, addend=add) and
                        body[off:off+4] == bytes(4) and im.operand(va, off) == dest, 'field')
                edge = dict(offset=off, destination=dest)
                edges.append(edge)
                if dest in TEXT:
                    data = TEXT[dest].encode()
                    require(kind == 'bytes' and bytes.fromhex(value) == data == im.at(dest, len(data)), 'literal')
                    edge['literal'] = TEXT[dest]
                elif dest == LOCATION:
                    require(kind == 'data', 'location')
                    edge.update(location(obj, symbol, im, rel))
                else:
                    op = b'\xff\x15' if rk == 9 else b'\xe8'
                    if (va, off) == (END, 222):
                        op = bytes.fromhex("ff25")  # tail release
                    require(kind == 'symbol' and names.setdefault(dest, value) == value and
                            body[off-len(op):off] == op, f'call {va:#x}+{off}')
                    edge['symbol'] = value
                    if rk == 4:
                        require(ROLES[dest] in value, 'role')
                    else:
                        target, role = SLOTS[dest]
                        require(role in value and rel[dest] == target, 'GOT')
                        edge['pointee'] = target
                        if dest in (PANIC, ERROR):
                            _, helper, fields = fs[value]
                            result = compare(helper, im.body(target), [m for m, _ in fields])
                            require(result['relocation_qualified'], 'error helper')
                            edge['helper_sha256'] = digest(helper)
        rows[va] = dict(start=va, end=im.ends[va], symbol=name, source_body_sha256=digest(body),
                        target_body_sha256=digest(im.body(va)), comparison=stats,
                        relocations=masks, edges=edges)
    row = rows.pop(WRITE)
    row['source_offset'] = 0
    return dict(target_sha256=R.SHA, records=[row], supporting=list(rows.values())), fs[names[WRITE]], fs


def controls(im, dirs):
    for folder, label, size, outer in zip(dirs, ['normal', 'tuple', 'scalar', 'small'],
                                         [1180, 935, 1180, 1180], [842, 421, 854, 842], strict=True):
        fs = extract(folder)
        _, parent_body, refs = fs[parent(fs)]
        name, = [v for _, (k, v) in refs if k == 'symbol' and 'serialize_newtype_struct' in v
                 and len(fs[v][1]) > 200]
        _, b, fields = fs[name]
        require((len(b), len(parent_body)) == (size, outer), label)
        print(label, outer, size, digest(b))
        if size == 1180:
            cmp = compare(b, im.body(WRITE), [m for m, _ in fields])
            if label == 'normal':
                offsets = cmp['non_relocation_difference_offsets']
                require((len(offsets), min(offsets), max(offsets)) == (39, 390, 468), 'allocation order')
                print('allocation order', offsets)
            else:
                require(cmp['relocation_qualified'], label)
        if label == 'small':
            reserve, = {v for _, (k, v) in fields if k == 'symbol' and 'do_reserve_and_handle' in v}
            grow, = [v for _, (k, v) in fs[reserve][2] if k == 'symbol' and 'finish_grow' in v]
            require(len(fs[grow][1]) == 206 and len(im.body(GROW)) == 233, 'growth control')
            print('finish_grow', len(fs[grow][1]), 'vs', len(im.body(GROW)))
def mutate(im, row, code):
    a = row['start']
    fields = row['relocations']

    def accepted(b):
        return len(b) == len(code) and compare(code, b, fields)['relocation_qualified'] and all(
            a+f['offset']+4+struct.unpack_from('<i', b, f['offset'])[0] == dest
            for f, dest in zip(fields, FIELDS[a], strict=True))

    b = im.body(a)
    require(accepted(b) and not accepted(b[:-1]) and not accepted(b+b'\0'), 'extent control')
    for i in range(len(b)):
        changed = bytearray(b)
        changed[i] ^= 1
        require(not accepted(changed), 'mutation')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('builds', nargs=6, type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    require(__debug__ and len({d.resolve() for d in args.builds}) == 6, 'distinct builds')
    im, rel = R.Image(R.NODE.read_bytes()), dynamic()
    print('Linux x86-64 node #115', R.SHA)
    first, repeat, *others = args.builds
    doc, (obj, body, _), fs = measure(first, im, rel)
    again, (_, other, _), _ = measure(repeat, im, rel)
    require(doc == again and body == other, 'repeat')
    for row in doc['records'] + doc['supporting']:
        va, name = row['start'], row['symbol']
        print(hex(va), hex(row['end']), row['comparison']['raw_equal_bytes'], 'raw',
              row['comparison']['non_relocation_bytes'], 'fixed', len(row['edges']), 'fields')
        mutate(im, row, fs[name][1])
    print('Both builds agree. All extent and single-byte mutations rejected.')
    for row in doc['records'] + doc['supporting']:
        va, name = row['start'], row['symbol']
        path = fs[name][0]
        if va != MARKER:
            frame.unwind(im, path, name, va)
        else:
            # The marker leaf has neither a CFI table header nor any row changes.
            e = frame.load('RE-005-node115-error-drop-glue', 'check.py')
            length = im.ends[va] - va
            rows = e.fde_rows(e.sh('readelf', '-wF', str(path)), 0, length)
            require(rows and all(r == [] for r in rows), 'marker CFI')
            match = 'pc=%016x..%016x' % (va, va + length)
            with subprocess.Popen(['readelf', '-wF', R.NODE], stdout=subprocess.PIPE, text=True) as proc:
                seen = [next(proc.stdout).strip() for line in proc.stdout if match in line]
                require(proc.wait() == 0 and seen == [''], 'target marker CFI')
            print(hex(va), 'no CFI row changes', e.lsda(str(path), name, va))
    controls(im, others)
    for file, data in [('bodies.bin', body), ('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE/file).write_bytes(data)
        require((HERE/file).read_bytes() == data, file)
        print(file, digest(data))
    if args.register:
        register(doc['records'])


def build_delta(records, bodies_sha, census_sha):
    source, proof = REL+'/bodies.bin', REL+'/census.json'
    row, = records
    require(row['start'] == WRITE and row['end'] == WRITE+1180, 'scope')
    window = dict(id=WINDOW_PREFIX+'52f9a30', component='foundation', dependency='vendored-crates', target='node115',
                  start=WRITE, end=row['end'], target_body_sha256=row['target_body_sha256'],
                  label='rmp-serde newtype writer for namedOutcomes',
                  boundary_basis='Whole FDE and STT_FUNC, equal CFI rows and raw LSDA',
                  source_kind='rmp-serde 1.3.0 with scratch inlining hints',
                  source=dict(path=source, encoding='binary', offset=0, body_sha256=row['source_body_sha256']),
                  evidence=proof, relocations=dict(path=proof, pointer=['records', 0, 'relocations']))
    return dict(windows=[window], evidence_sha256={source: bodies_sha, proof: census_sha})


def register(rows):
    # Run the repository registrar once, then route its output to the owning shard.
    require(HERE == ROOT/REL, 'packet path')
    for w in load_registry(ROOT)['windows']:
        if w['target'] == 'node115' and not w['id'].startswith(WINDOW_PREFIX):
            for row in rows:
                require(w['end'] <= row['start'] or w['start'] >= row['end'], w['id'])
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        scratch = Path(tmp)
        folder = scratch/REL
        folder.mkdir(parents=True)
        for name in ('census.py', 'census.json', 'bodies.bin'):
            (folder/name).symlink_to(HERE/name)
        index = scratch/'research/byte-windows.json'
        index.write_text(json.dumps(dict(windows=[], evidence_sha256={}), sort_keys=True))
        previous = register_census_delta.ROOT
        try:
            register_census_delta.ROOT = scratch
            register_census_delta.register(folder)
        finally:
            register_census_delta.ROOT = previous
        result = json.loads(index.read_bytes())
    for component, shard in [('foundation', 'dep-vendored-crates-06')]:
        path = ROOT/'research/byte-windows'/(shard+'.json')
        doc = json.loads(path.read_bytes())
        doc['windows'] = [w for w in doc['windows'] if not w['id'].startswith(WINDOW_PREFIX)]
        doc['windows'].extend(w for w in result['windows'] if w['component'] == component)
        path.write_text(json.dumps(doc, separators=(',', ':'), ensure_ascii=False, sort_keys=True)+'\n')
    pins = json.loads((ROOT/'research/byte-windows.json').read_bytes())['evidence_sha256']
    replace_windows(ROOT, {}, {**pins, **result['evidence_sha256']})


if __name__ == '__main__':
    main()
