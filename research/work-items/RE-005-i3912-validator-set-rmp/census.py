"""RE-005 #3912. Verify both ValidatorProfile writers and the owned set sequence."""
import argparse
import json
from pathlib import Path
import struct
import sys
import tempfile

from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
REL = 'research/work-items/RE-005-i3912-validator-set-rmp'
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT/'research/work-items/RE-005-i3912-settlement-iterator'))
from census import R, frame, operands
from byte_progress import require, compare, digest, load_registry
from byte_windows_io import replace_windows
import register_census_delta

WINDOW_PREFIX = 'node115-aw-validator-set-rmp-'
SEQ, OWN, REF = 0x52871c0, 0x57cb520, 0x57cb780
SIZES = {SEQ: 667, OWN: 246, REF: 279}
FREE, RESUME = 0x64df4a0, 0x63f0a50
# Expected PC-relative destinations, before following GOT slots.
FIELDS = {
    SEQ: [0x57cee80, 0x64df480, OWN, 0x513d260, OWN, FREE, 0x5306d60,
          0x64a46c8, 0x64df520, 0x64df498, FREE, RESUME],
    OWN: [0x64e61c0, 0x64e61c8, 0x447160, 0x64df6e8, 0x57cf5d0, FREE, FREE, RESUME],
    REF: [0x64e61c0, 0x64e61c8, 0x447160, 0x64df6e8, 0x57cf860, FREE, FREE, RESUME],
    0x44e61c0: [0x64e0a98, 0x43b857, 0x64df6f0],
    0x4301af0: [0x64e0ae0, 0x43b857, 0x64df6f0],
    0x150d0c0: [0x64e0b78, 0x43b857, 0x64df6f0],
    0x5bb78a0: [0x5bb77d0, 0x9400d5, 0x64df6f0],
    0x5bb77d0: [0x64ec1a8],
}
GOT = {0x64df480: 0x6355830, FREE: 0x635de30, 0x64df520: 0x1681da0,
       0x64df498: 0x141e264, 0x64e61c0: 0x44e61c0, 0x64e61c8: 0x4301af0,
       0x64df6e8: 0x141e3a0, 0x64e0a98: 0x1689420, 0x64e0ae0: 0x150d0c0,
       0x64e0b78: 0x5bb78a0, 0x64df6f0: 0x1680500, 0x64ec1a8: 0x5bb7fe0}
ROLES = {0x57cee80: '15write_array_len', OWN: 'ValidatorProfile$GT$9serialize',
         0x513d260: 'btree..map..Iter', 0x5306d60: 'SerializeSeq$GT$3end',
         0x6355830: '_rjem_malloc', 0x635de30: '_rjem_sdallocx', RESUME: '_Unwind_Resume',
         0x1681da0: 'panic_const_add_overflow', 0x141e264: 'handle_error',
         0x44e61c0: 'display..Power', 0x4301af0: 'display..Address', 0x141e3a0: 'format_inner',
         0x57cf5d0: 'write_str', 0x57cf860: 'write_str', 0x150d0c0: 'display..Hex',
         0x1689420: 'num3impy', 0x1680500: '4core3fmt5write', 0x5bb78a0: 'display..Bytes',
         0x5bb77d0: 'LowerHex', 0x5bb7fe0: 'LowerHex'}


def bindings(im):
    with R.NODE.open('rb') as stream:
        elf = ELFFile(stream)
        rel = {r['r_offset']: r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
               if r['r_info_type'] == 8}
        require(all(rel[k] == v for k, v in GOT.items()), 'GOT')
        sym = elf.get_section_by_name('.dynsym')
        slot, = [r['r_offset'] for r in elf.get_section_by_name('.rela.plt').iter_relocations()
                 if r['r_info_type'] == 7 and sym.get_symbol(r['r_info_sym']).name == '_Unwind_Resume']
        require(im.at(RESUME, 2) == b'\xff\x25' and im.operand(RESUME, 2) == slot == 0x64ee178, 'PLT')
        return rel


def parents(im):
    for start, site, callee, packet, file in [
        (0x518b5e0, 0x518b677, SEQ, 'RE-010-i3912-action-serializers-rmp0814', 'records.json'),
        (0x518b900, 0x518b9a1, 0x52e4550, 'RE-010-alt-action-serializers', 'comparison.json'),
    ]:
        folder = HERE.parent/packet
        doc = json.loads((folder/file).read_bytes())
        row, = [r for r in doc['records'] if r['start'] == start]
        src = doc['sources'][row['source']] if 'sources' in doc else row
        code = (folder/'bodies.bin').read_bytes()[row['source_offset']:][:row['end']-start]
        require(doc['target_sha256'] == R.SHA and 'ValidatorSet$GT$9serialize' in row['symbol']
                and digest(code) == row['source_body_sha256'] and im.ends[start] == row['end']
                and compare(code, im.body(start), src['relocations'])['relocation_qualified'], 'parent')
        sym, = [ref[1] for m, ref in zip(src['relocations'], src['refers'], strict=True)
                if m['offset'] == site+1-start and m['kind'] == 4 and ref[0] == 'symbol']
        require('collect_seq' in sym and im.at(site, 1) == b'\xe8' and im.operand(site, 1) == callee,
                'parent call')
        print(hex(start), hex(row['end']), 'ValidatorSet', hex(site), '->', hex(callee))
    for a, sites in [(SEQ, [OWN, OWN]), (0x52e4550, [REF, OWN])]:
        require(len(im.body(a)) == 667, 'sequence extent')
        for o, dst in zip([347, 395], sites, strict=True):
            require(im.at(a+o, 1) == b'\xe8' and im.operand(a+o, 1) == dst, 'element')
            print(hex(a+o), im.at(a+o, 5).hex(), '->', hex(dst))


def separate(im, a):
    packet = {0x6355830: 'jemalloc-source', 0x635de30: 'jemalloc-source',
              0x57cf860: 'rmp-encode', 0x5bb7fe0: 'primitive-types',
              0x5306d60: 'thinlto-external-slots'}[a]
    folder = HERE.parent/('RE-002-node115-'+packet+'-link')
    doc = json.loads((folder/'linked-comparison.json').read_bytes())
    row, = [v for v in doc['records'] if v.get('start') == a or v['id'].endswith(f'-{a:x}')]
    require(doc['target_sha256'] == R.SHA, 'linked input')
    code = (folder/'linked-code.bin').read_bytes()
    if a == 0x5306d60:
        b = code[row['source_offset']:][:row['end']-a]
        require(digest(b) == row['source_body_sha256'] and
                compare(b, im.body(a), row['relocations'])['relocation_qualified'], 'sequence end')
    else:
        b = code[row['offset']:][:len(im.body(a))]
        symbol = row['symbol'] if 'symbol' in row else row['builds'][0]['symbol']
        require(b == im.body(a) and digest(b) == row['sha256'] and ROLES[a] in symbol, 'link')
    return row['id']


def location(obj, sym, im, rel):
    sec = obj.get_section(sym['st_shndx'])
    fix, = obj.get_section_by_name('.rela'+sec.name).iter_relocations()
    require((fix['r_offset'], fix['r_info_type'], fix['r_addend']) == (0, 1, 0), 'Location pointer')
    path = obj.get_section_by_name('.symtab').get_symbol(fix['r_info_sym'])
    length, line, col = struct.unpack('<QII', sec.data()[8:])
    data = obj.get_section(path['st_shndx']).data()[path['st_value']:][:length]
    size, ln, column = struct.unpack('<QII', im.at(0x64a46d0, 16))
    require((line, col) == (ln, column) == (525, 17) and data.endswith(b'rmp-serde-1.3.0/src/encode.rs')
            and im.at(rel[0x64a46c8], size).endswith(b'rmp-serde/src/encode.rs'), 'Location suffix')
    return dict(line=line, column=col, paths_equal=False, target_length=size)


def extract(d):
    return {n: (p, b, f) for p in sorted(d.glob('profiles.*.o')) for n, b, f in R.read_object(p)[0]}


def select(fs):
    seq, = [n for n, (_, b, _) in fs.items() if 'collect_seq' in n and len(b) == 667]
    caller, = [v for n, v in fs.items() if '8profiles5write17h' in n]
    require(any(ref == ('symbol', seq) for _, ref in caller[2]), 'compiler caller')
    elems = {n for n in fs if 'ValidatorProfile$GT$9serialize' in n}
    owned, = {n for _, (_, n) in fs[seq][2] if n in elems}
    other, = elems - {owned}
    require([f['offset'] for f, ref in fs[seq][2] if ref == ('symbol', owned)] == [348, 396],
            'same owned element')
    return {SEQ: seq, OWN: owned, REF: other}


def check_fields(im, rel, fs, a, name):
    path, code, fields = fs[name]
    stats = compare(code, im.body(a), [m for m, _ in fields])
    require(stats['relocation_qualified'], 'fixed bytes')
    edges = []
    with path.open('rb') as stream:
        obj = ELFFile(stream)
        raw = operands(obj, name)
        for (m, (kind, sym)), (actual, symbol), dst in zip(fields, raw, FIELDS[a], strict=True):
            o = m['offset']
            if dst in GOT:
                typ = 9
            elif dst == RESUME or (dst in im.ends and dst != 0x5bb77d0):
                typ = 4
            else:
                typ = 2
            require(actual == m == dict(offset=o, width=4, kind=typ, addend=-4)
                    and code[o:o+4] == bytes(4) and im.operand(a, o) == dst, 'relocation')
            edge = dict(offset=o, destination=dst)
            edges.append(edge)
            if dst == 0x64a46c8:
                edge['location'] = location(obj, symbol, im, rel)
                continue
            if kind == 'bytes':
                require(dst in (0x447160, 0x43b857, 0x9400d5)
                        and im.at(dst, len(sym)//2).hex() == sym, 'format')
                edge['literal'] = sym
                continue
            addr = GOT.get(dst, dst)
            require(kind == 'symbol' and ROLES[addr] in sym and dst not in (0x447160, 0x43b857, 0x9400d5), 'role')
            edge.update(symbol=sym, resolved=addr)
            if addr == RESUME:
                continue
            edge['target_size'] = len(im.body(addr))
            if addr in (0x6355830, 0x635de30):
                edge['external'] = separate(im, addr)
                continue
            _, b, f = fs[sym]
            edge.update(compiled_size=len(b), compiled_sha256=digest(b))
            if addr in (0x5306d60, 0x57cf860, 0x5bb7fe0):
                require(len(b) != len(im.body(addr)), 'revisit helper')
                edge['external'] = separate(im, addr)
            else:
                require(compare(b, im.body(addr), [m for m, _ in f])['relocation_qualified'],
                        'helper '+hex(addr))
                if addr in FIELDS and addr not in SIZES:
                    edge['children'] = check_fields(im, rel, fs, addr, sym)[1]
    return stats, edges


def measure(im, rel, fs):
    rows, bodies = [], bytearray()
    for a, name in select(fs).items():
        path, b, fields = fs[name]
        require(len(b) == SIZES[a] and im.ends[a] == a+len(b), 'FDE extent')
        stats, edges = check_fields(im, rel, fs, a, name)
        rows.append(dict(start=a, end=im.ends[a], symbol=name, object_sha256=digest(path.read_bytes()),
                         source_offset=len(bodies), source_body_sha256=digest(b),
                         target_body_sha256=digest(im.body(a)), comparison=stats,
                         relocations=[m for m, _ in fields], edges=edges))
        bodies.extend(b)
    return rows, bytes(bodies)


def controls(im, rel, fs, expected):
    names = select(fs)
    sizes = [len(fs[names[a]][1]) for a in (OWN, REF)]
    _, code, fields = fs[names[SEQ]]
    require(sizes == expected and compare(code, im.body(SEQ),
            [m for m, _ in fields])['relocation_qualified'], 'control')
    try:
        check_fields(im, rel, fs, SEQ, names[SEQ])
    except ValueError as error:
        require('Unequal/empty comparison extent' in str(error), 'wrong rejection')
    else:
        raise AssertionError('accepted different element')
    print('Rejected 667-byte fixed match with profile sizes', sizes)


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
    parser.add_argument('builds', type=Path, nargs=4)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    require(len({p.resolve() for p in args.builds}) == 4 and __debug__, 'distinct builds and assertions')
    first, second, borrow, split = args.builds
    im = R.Image(R.NODE.read_bytes())
    print('Linux x86-64 node #115', R.SHA)
    parents(im)
    rel = bindings(im)
    fs = extract(first)
    rows, bodies = measure(im, rel, fs)
    require((rows, bodies) == measure(im, rel, extract(second)), 'repeat build')
    controls(im, rel, extract(borrow), [217, 250])
    controls(im, rel, extract(split), [279, 279])
    for row in rows:
        a, name = row['start'], row['symbol']
        path, code, _ = fs[name]
        stats = row['comparison']
        print(hex(a), hex(row['end']), 'raw', stats['raw_equal_bytes'], 'fixed',
              stats['non_relocation_bytes'], 'operands', len(row['edges']))
        print(' '.join(f"+{e['offset']}->{e['destination']:#x}" for e in row['edges']))
        mutate(im, row, code)
        frame.unwind(im, path, name, a)
    print('Two builds agree. Rejected +/-1 extents and', len(bodies), 'single-byte XOR-1 changes.')
    doc = dict(target_sha256=R.SHA, records=rows)
    for file, data in [('bodies.bin', bodies), ('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE/file).write_bytes(data)
        require((HERE/file).read_bytes() == data, file)
        print(file, digest(data))
    if args.register:
        register(rows)


def build_delta(records, bodies_sha, census_sha):
    source, proof = REL+'/bodies.bin', REL+'/census.json'
    windows = []
    for i, (row, a) in enumerate(zip(records, SIZES, strict=True)):
        require(row['start'] == a and row['end'] == a+SIZES[a], 'scope')
        window = dict(
            id=WINDOW_PREFIX+format(a, 'x'), component='foundation' if a == SEQ else 'action-wire',
            target='node115', start=a, end=row['end'], target_body_sha256=row['target_body_sha256'],
            label=('rmp-serde collect_seq over ValidatorSet profiles' if a == SEQ else
                   'ValidatorProfile::serialize MessagePack '+('owned' if a == OWN else 'borrowed')),
            boundary_basis='Whole .text FDE and STT_FUNC, equal CFI rows and raw LSDA',
            source_kind=('locked rmp-serde 1.3.0 generic' if a == SEQ else 'independent Rust reconstruction'),
            source=dict(path=source, encoding='binary', offset=row['source_offset'],
                        body_sha256=row['source_body_sha256']),
            evidence=proof, relocations=dict(path=proof, pointer=['records', i, 'relocations']))
        if a == SEQ:
            window['dependency'] = 'vendored-crates'
        windows.append(window)
    return dict(windows=windows, evidence_sha256={source: bodies_sha, proof: census_sha})


def register(rows):
    # Run the repository registrar once, then route its output to the two owning shards.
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
    for component, shard in [('foundation', 'dep-vendored-crates-06'), ('action-wire', 'fp-action-wire')]:
        path = ROOT/'research/byte-windows'/(shard+'.json')
        doc = json.loads(path.read_bytes())
        doc['windows'] = [w for w in doc['windows'] if not w['id'].startswith(WINDOW_PREFIX)]
        doc['windows'].extend(w for w in result['windows'] if w['component'] == component)
        path.write_text(json.dumps(doc, separators=(',', ':'), ensure_ascii=False, sort_keys=True)+'\n')
    pins = json.loads((ROOT/'research/byte-windows.json').read_bytes())['evidence_sha256']
    replace_windows(ROOT, {}, {**pins, **result['evidence_sha256']})


if __name__ == '__main__':
    main()
