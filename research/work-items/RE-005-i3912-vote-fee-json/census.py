"""RE-005 #3912. Follow the vote executors into serde_json and NewFeeSchedule cleanup."""
import argparse
import json
from pathlib import Path
import struct
import sys
import tempfile

from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
REL = 'research/work-items/RE-005-i3912-vote-fee-json'
WINDOW_PREFIX = 'node115-aw-vote-fee-json-'
sys.path.insert(0, str(ROOT/'research/work-items/RE-005-i3912-settlement-iterator'))
from census import R, frame, operands
from byte_progress import require, digest, compare, load_registry
from byte_windows_io import replace_windows
import register_census_delta

WRAP, READ, DROP, PEEK = 0x5258d10, 0x5268f00, 0x525c120, 0x5259050
SIZES = {WRAP: 315, READ: 8213, DROP: 215}
SLOTS = {0x64df4a0: (0x635de30, '_rjem_sdallocx'), 0x64df508: ('memcpy', 'memcpy'),
         0x64df4c0: (0x1680cab, 'panic_in_cleanup'), 0x64df520: (0x1681da0, 'panic_const_add_overflow'),
         0x64df848: (0x1681e40, 'panic_const_sub_overflow'), 0x64e08f8: (0x5c56b60, '9parse_str')}
VTABLE = {0x64a4058: 0x5c4f180, 0x64a4608: 0x5616550}
LOC = {0x64a41c8: b'read.rs', 0x64a4490: b'de.rs', 0x64a4478: b'de.rs'}


def dynamic():
    with R.NODE.open('rb') as f:
        obj = ELFFile(f)
        table = obj.get_section_by_name('.rela.dyn')
        symbols = obj.get_section(table['sh_link'])
        return {r['r_offset']: r['r_addend'] if r['r_info_type'] == 8 else symbols.get_symbol(r['r_info_sym']).name
                for r in table.iter_relocations() if r['r_info_type'] in (6, 8)}


def data_ref(obj, sym, dst, im, rel, fs):
    sec = obj.get_section(sym['st_shndx'])
    r, = obj.get_section_by_name('.rela'+sec.name).iter_relocations()
    off = r['r_offset']
    require(sym['st_value'] == 0 and r['r_info_type'] == 1, 'data binding')
    ref = obj.get_section_by_name('.symtab').get_symbol(r['r_info_sym'])
    raw = sec.data()
    t = im.at(dst, len(raw))
    dest = rel[dst+off]
    if dst in VTABLE:
        require(raw == t and len(t) == 32 and off == 24 and r['r_addend'] == 0 and
                dest == VTABLE[dst] and 'Expected$GT$3fmt' in ref.name, 'vtable')
        _, body, fields = fs[ref.name]
        return dict(method=ref.name, target=dest, size=len(body),
                    qualified=len(body) == len(im.body(dest)) and
                    compare(body, im.body(dest), [m for m, _ in fields])['relocation_qualified'])
    require(off == 0 and raw[:8] == t[:8] == bytes(8), 'string reference')
    at = ref['st_value']+r['r_addend']
    n = int.from_bytes(raw[8:16], 'little')
    value = obj.get_section(ref['st_shndx']).data()[at:at+n]
    target = im.at(dest, int.from_bytes(t[8:16], 'little'))
    if dst == 0x64a40c8:
        require(raw == t and value == target == b'struct NewFeeSchedule with 8 elements', 'expectation')
        return dict(text=value.decode(), target=dest)
    suffix = b'/src/'+LOC[dst]
    require(value.endswith(suffix) and target.endswith(suffix) and raw[16:] == t[16:], 'panic source')
    return dict(file=LOC[dst].decode(), line_column=struct.unpack('<II', raw[16:]),
                path_lengths=[len(value), len(target)])


def extract(folder):
    fs, shared = {}, {}
    for p in sorted(folder.glob('fees.*.o')):
        found, data = R.read_object(p)
        shared.update(data)
        for n, b, f in found:
            fs[n] = p, b, f
    root, = [n for n in fs if 'serde_json2de10from_trait' in n]
    calls = fs[root][2]
    names = {WRAP: root, READ: calls[0][1][1], PEEK: calls[2][1][1], DROP: calls[3][1][1]}
    require('18deserialize_struct' in names[READ] and 'peek_error' in names[PEEK] and
            'drop_in_place$LT$family_b..misc..NewFeeSchedule' in names[DROP], 'roles')
    return fs, shared, names


def measure(folder, im, rel):
    fs, shared, names = extract(folder/'full')
    rows, bodies = [], bytearray()
    for a, size in SIZES.items():
        name = names[a]
        path, code, fields = fs[name]
        masks = [m for m, _ in fields]
        require(im.ends[a] == a+size and len(code) == size, 'extent')
        stats = compare(code, im.body(a), masks)
        require(stats['relocation_qualified'], 'fixed bytes')
        edges = []
        with path.open('rb') as f:
            obj = ELFFile(f)
            for (m, what), (raw, sym) in zip(fields, operands(obj, name), strict=True):
                o, k = m['offset'], m['kind']
                dst = im.operand(a, o)
                require(raw == m and m['addend'] == -4 and code[o:o+4] == bytes(4), 'object field')
                edge = dict(destination=dst)
                edges.append(edge)
                kind, v = what
                if k == 2 and kind == 'symbol' and v in shared:
                    kind, v = shared[v]
                if kind in ('bytes', 'table'):
                    require(k == 2 and R.refers(im, a, o, (kind, v)), 'literal/table')
                    edge[kind] = v
                    continue
                if kind == 'data':
                    require(k == 2, 'record')
                    edge.update(data_ref(obj, sym, dst, im, rel, fs))
                    continue
                require(kind == 'symbol', 'role')
                edge['symbol'] = v
                if k == 9:
                    bound, role = SLOTS[dst]
                    require(role in v and rel[dst] == bound and code[o-2:o] == (b'\xff\x25' if (a, o) == (DROP, 180) else b'\xff\x15'), 'GOT call')
                    edge['resolved'] = bound
                    if v in ('memcpy', '_rjem_sdallocx'):
                        continue
                    dst = bound
                elif k == 2:
                    require(dst == 0x5616320 and 'Display$GT$3fmt' in v, 'Display method')
                else:
                    require(k == 4 and code[o-1] == 0xe8, 'direct call')
                    if dst == 0x63f0a50:
                        require(v == '_Unwind_Resume', 'resume')
                        continue
                require(names.setdefault(dst, v) == v, 'common destination')
                _, helper, refs = fs[v]
                target = im.body(dst)
                edge.update(compiled=len(helper), target=len(target))
                if dst == 0x5c56b60:
                    require((len(helper), len(target)) == (1069, 619), 'parse_str control')
                    continue
                check = compare(helper, target, [x for x, _ in refs])
                bad = check['non_relocation_difference_offsets']
                if dst == 0x5246190:
                    require('BTreeMap' in v and len(helper) == 845 and len(bad) == 14, 'tree control')
                    edge['fixed_differences'] = bad
                else:
                    require(not bad, 'callee '+hex(dst))
                    edge['equal_fixed'] = check['non_relocation_bytes']
        rows.append(dict(start=a, end=a+size, symbol=name, source_offset=len(bodies),
                         source_body_sha256=digest(code), target_body_sha256=digest(im.body(a)),
                         relocations=masks, edges=edges, comparison=stats))
        bodies.extend(code)
    return rows, bytes(bodies), fs


def controls(row, im, code):
    target = im.body(row['start'])
    def accepted(b):
        if len(b) != len(code) or not compare(code, b, row['relocations'])['relocation_qualified']:
            return False
        for m, edge in zip(row['relocations'], row['edges'], strict=True):
            off = m['offset']
            if row['start']+off+4+struct.unpack_from('<i', b, off)[0] != edge['destination']:
                return False
        return True

    require(accepted(target), 'positive')
    for b in (target[:-1], target+b'\x00'):
        require(not accepted(b), 'extent')
    for i in range(len(target)):
        test = bytearray(target)
        test[i] ^= 1
        require(not accepted(test), 'bit change')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('builds', type=Path, nargs=2)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    a, b = args.builds
    require(a.resolve() != b.resolve() and __debug__, 'build roots')
    im = R.Image(R.NODE.read_bytes())
    rel = dynamic()
    print('Linux x86-64 node #115', R.SHA)
    for caller, site in [(0x538cd30, 0x539085d), (0x5397b50, 0x539b67d)]:
        require(im.ends[caller] == caller+44573 and im.at(site, 1) == b'\xe8' and
                im.operand(site, 1) == WRAP, 'call')
        print(hex(caller), hex(site), im.at(site, 5).hex(), '->', hex(WRAP))
    for site, step, inner, option in [(0x526a0f6, 0x5257bc0, 0x5257c07, 0x4d437a0),
                                      (0x526aac5, 0x5257c40, 0x5257c81, 0x4d42fd0)]:
        require(im.at(site, 1) == im.at(inner, 1) == b'\xe8' and im.operand(site, 1) == step
                and step <= inner < im.ends[step] and im.operand(inner, 1) == option, 'sequence field')
    require(im.at(0x929bd4, 18) == b'StakeDiscountTiers', 'tier literal')
    rows, data, fs = measure(a, im, rel)
    require(measure(b, im, rel)[:2] == (rows, data), 'repeat')
    for variant, expected in [('units', [335, 8584, 102, 215]), ('newer', [315, 8213, 207, 215])]:
        for folder in args.builds:
            other, _, names = extract(folder/variant)
            require([len(other[n][1]) for n in names.values()] == expected, variant)
        print(variant, expected)
    for row in rows:
        path, code, _ = fs[row['symbol']]
        controls(row, im, code)
        stats = row['comparison']
        print(hex(row['start']), hex(row['end']), 'raw', stats['raw_equal_bytes'], 'fixed',
              stats['equal_non_relocation_bytes'], 'fields', len(row['edges']))
        frame.unwind(im, path, row['symbol'], row['start'])
    print('Two builds agree. Rejected both length changes and', len(data), 'single byte XOR controls.')
    doc = dict(target_sha256=R.SHA, records=rows)
    for filename, blob in [('bodies.bin', data), ('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE/filename).write_bytes(blob)
        require((HERE/filename).read_bytes() == blob, filename)
        print(filename, digest(blob))
    if args.register:
        register(rows)


def build_delta(records, bodies_sha, census_sha):
    source, proof = REL+'/bodies.bin', REL+'/census.json'
    labels = {WRAP: 'serde_json from_trait for NewFeeSchedule (StrRead)',
              READ: 'serde_json deserialize_struct for NewFeeSchedule (StrRead)',
              DROP: 'drop_in_place of NewFeeSchedule'}
    windows = []
    for i, (row, a) in enumerate(zip(records, SIZES, strict=True)):
        require(row['start'] == a and row['end'] == a+SIZES[a], 'scope')
        windows.append(dict(
            id=WINDOW_PREFIX+format(a, 'x'), component='foundation',
            dependency='rust-core' if a == DROP else 'vendored-crates',
            target='node115', start=a, end=row['end'], target_body_sha256=row['target_body_sha256'],
            label=labels[a], boundary_basis='Whole FDE and STT_FUNC, equal CFI rows and raw LSDA',
            source_kind='rustc 1.95.0 drop glue' if a == DROP else 'serde_json 1.0.152 generic',
            source=dict(path=source, encoding='binary', offset=row['source_offset'],
                        body_sha256=row['source_body_sha256']),
            evidence=proof, relocations=dict(path=proof, pointer=['records', i, 'relocations'])))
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
    for dependency, shard in [('vendored-crates', 'dep-vendored-crates-06'), ('rust-core', 'dep-rust-core-02')]:
        path = ROOT/'research/byte-windows'/(shard+'.json')
        doc = json.loads(path.read_bytes())
        doc['windows'] = [w for w in doc['windows'] if not w['id'].startswith(WINDOW_PREFIX)]
        doc['windows'].extend(w for w in result['windows'] if w['dependency'] == dependency)
        path.write_text(json.dumps(doc, separators=(',', ':'), ensure_ascii=False, sort_keys=True)+'\n')
    pins = json.loads((ROOT/'research/byte-windows.json').read_bytes())['evidence_sha256']
    replace_windows(ROOT, {}, {**pins, **result['evidence_sha256']})


if __name__ == '__main__':
    main()
