"""RE-005 #3912. Verify nested Content decoding of the VoteJail timestamp."""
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
REL = 'research/work-items/RE-005-i3912-vote-jail-time'
WINDOW_PREFIX = 'node115-aw-vote-jail-time-'
BASE = ROOT/'research/work-items'
sys.path.insert(0, str(BASE/'RE-005-i3912-settlement-iterator'))
sys.path.insert(0, str(ROOT/'tools'))
from byte_windows_io import replace_windows
import register_census_delta
from census import R, frame, operands
from byte_progress import require, compare, digest, load_registry


PARENT, WRITE, VISIT, SIGNER = 0x5793fc0, 0x5743a60, 0x579ddb0, 0x57407d0
FREE, RESUME = 0x64df4a0, 0x63f0a50
FIELDS = {
    WRITE: [VISIT, FREE, VISIT, VISIT, FREE, FREE, FREE, RESUME],
    VISIT: [0x9312c8, 0x6405668, 0x6405818, 0x1620be0, 0x64e1260, 0x579d220, 0x64ac2f0,
            0x64dfed0, 0x57a6f70, 0x44f07a, 0x4892290, 0x6405668, 0x6405818, 0x1620be0,
            0x64e1260, 0x48920a0, FREE, 0x48920a0, 0x57aa810, 0x64ac2f0, 0x57ae710, FREE,
            RESUME, 0x57aa810, RESUME, 0x64df4c0],
}
SLOTS = {FREE: 0x635de30, 0x64e1260: 0x1627e60, 0x64dfed0: 0x5c4f380, 0x64df4c0: 0x1680cab}
DATA = {0x9312c8, 0x6405668, 0x6405818, 0x64ac2f0, 0x57a6f70, 0x44f07a}

FIELDS[PARENT] = [
    0x93108c, 0x64b7e68, 0x64b7cd8, 0x64dfed0, 0x57a6f70, 0x446a6b, 0x4892290, 0x93a40b,
    0x93a40f, 0x64b7db8, 0x47d2c90, 0x59ff840, 0x59ff840, 0x64b7e68, 0x64b7cd8, 0x64dfed0,
    0x57a6f70, 0x446a6b, 0x4892290, 0x93a40b, 0x93a40f, 0x64b7db8, 0x47d2c90, 0x93a411,
    0x93a419, 0x57aa810, 0x93a411, 0x93a419, 0x64df4a0, 0x5743a60, 0x57407d0, 0x64adc10,
    0x57ae710, 0x64afae8, 0x64ac240, 0x47d2d20, 0x59d1370, 0x57407d0, 0x5743a60, 0x59d1370,
    0x64b01c0, 0x47d2d20, 0x932e18, 0x5616320, 0x4325c4, 0x4892290, 0x9333e1, 0x5616320,
    0x4325c4, 0x4892290, 0x57ae650, 0x59d56b0, 0x57aa810, 0x93506c, 0x64b0240, 0x64df770,
    0x9333e1, 0x5616320, 0x43351a, 0x4892290, 0x64af220, 0x64ac240, 0x64dfed0, 0x57a6f70,
    0x44f07a, 0x4892290, 0x932e18, 0x5616320, 0x43351a, 0x4892290, 0x57ae540, 0x64af220,
    0x64ac240, 0x64dfed0, 0x57a6f70, 0x44f07a, 0x4892290, 0x57aa810, 0x57aa810, 0x57aa810,
    0x64df4c0, 0x64df4a0, 0x57aa810, 0x64df4c0, 0x59d1370, 0x64df4c0, 0x57ad400, 0x57aa810,
    0x63f0a50, 0x64df4c0, 0x64df4c0,
]
DATA.update({0x4325c4, 0x43351a, 0x446a6b, 0x44f07a, 0x5616320, 0x57a6f70, 0x64ac240, 0x64adc10, 0x64af220, 0x64afae8, 0x64b01c0, 0x64b0240, 0x64b7cd8, 0x64b7db8, 0x64b7e68, 0x93108c, 0x932e18, 0x9333e1, 0x93506c, 0x93a40b, 0x93a40f, 0x93a411, 0x93a419})
SLOTS[0x64df770] = 0x1680bd0


def dynamic():
    with R.NODE.open('rb') as f:
        obj = ELFFile(f)
        table = obj.get_section_by_name('.rela.dyn')
        symbols = obj.get_section(table['sh_link'])
        return {r['r_offset']: r['r_addend'] if r['r_info_type'] == 8 else symbols.get_symbol(r['r_info_sym']).name
                for r in table.iter_relocations() if r['r_info_type'] in (6, 8)}


def extract(folder):
    return {n: (p, b, f) for p in sorted(folder.glob('vote.*.o')) for n, b, f in R.read_object(p)[0]}


def variant(fs):
    entry, = [(b, f) for n, (_, b, f) in fs.items() if 'VariantDeserializer' in n and 'struct_variant' in n]
    b, fields = entry
    return len(b), [(m['offset'], v) for m, (k, v) in fields
                    if k == 'symbol' and 'deserialize_newtype_struct' in v]


def callers(fs, parent, im):
    # Follow the compiled references to this exact specialization.
    enum, = [n for n in fs if 'ContentDeserializer' in n and 'deserialize_enum' in n]
    names = {0x569f170: enum, PARENT: parent}
    links = []
    for va, off, dest, role in [(0x569f170, 445, 0x59febd0, 'CSignerAction'),
                                (0x59febd0, 22, 0x567fee0, 'variant_seed'),
                                (0x59febd0, 177, PARENT, 'struct_variant')]:
        _, body, refs = fs[names[va]]
        name, = [v for m, (k, v) in refs if k == 'symbol' and m == dict(
            offset=off, kind=4, width=4, addend=-4)]
        require(role in name and names.setdefault(dest, name) == name and body[off-1] == 0xe8 and
                im.operand(va, off) == dest, 'upstream symbol or destination')
        links.append([va+off-1, dest])
    for va in [0x569f170, 0x59febd0, 0x567fee0]:
        _, b, refs = fs[names[va]]
        require(len(b) == len(im.body(va)) and
                compare(b, im.body(va), [m for m, _ in refs])['relocation_qualified'], 'upstream FDE')
    return links


def measure(folder, im, rel):
    fs = extract(folder)
    size, calls = variant(fs)
    require(size == 3561 and [o for o, _ in calls] == [1129, 1262, 1524, 1639], 'parent')
    wrapper, signer, s2, w2 = [v for _, v in calls]
    require(wrapper == w2 and signer == s2 and 'ContentDeserializer' in wrapper, 'call identity')
    require(len(im.body(PARENT)) == 3561 and im.at(0x93a40b, 16) == b'signerjail_until', 'fields')
    for addr, dest in [(0x5794428, WRITE), (0x57944ad, SIGNER), (0x57945b3, SIGNER), (0x5794626, WRITE)]:
        require(im.at(addr, 1) == b'\xe8' and im.operand(PARENT, addr+1-PARENT) == dest, 'xref')
    _, sb, sf = fs[signer]
    require(compare(sb, im.body(SIGNER), [m for m, _ in sf])['relocation_qualified'], 'signer')
    parent, = [n for n in fs if 'VariantDeserializer' in n and 'struct_variant' in n]
    names, rows = {WRITE: wrapper, PARENT: parent, SIGNER: signer}, {}
    for va, destinations in FIELDS.items():
        name = names[va]
        if va == VISIT:
            require('InnerTime' in name and 'visit_newtype_struct' in name, 'inner visitor')
        path, body, refs = fs[name]
        masks = [m for m, _ in refs]
        stats = compare(body, im.body(va), masks)
        require(stats['relocation_qualified'] and len(body) == im.ends[va]-va, 'FDE')
        edges = []
        with path.open('rb') as f:
            obj = ELFFile(f)
            require([m for m, _ in operands(obj, name)] == masks, 'STT_FUNC')
        for (m, (kind, value)), dest in zip(refs, destinations, strict=True):
            off = m['offset']
            rk = 9 if dest in SLOTS else 2 if dest in DATA else 4
            require(m == dict(offset=off, kind=rk, width=4, addend={0x93a40f: 0, 0x93a419: 4, 0x6405818: 428}.get(dest, -4))
                    and body[off:off+4] == bytes(4) and im.operand(va, off) == dest, 'operand')
            edge = dict(offset=off, destination=dest, kind=kind)
            edges.append(edge)
            if dest == 0x9312c8:
                targets = [dest+i-va for i in struct.unpack('<4i', im.at(dest, 16))]
                require(kind == 'table' and targets == value == [51, 533, 381, 416], 'dispatch')
                edge['targets'] = targets
            if dest == 0x93108c:
                require(kind == 'table' and len(value) > 4, 'variant dispatch')
                count = len(value)
                jumps = struct.unpack('<'+str(count)+'i', im.at(dest, 4*count))
                require([dest+i-va for i in jumps] == value, 'variant offsets')
                edge['targets'] = value
            if kind == 'bytes':
                literal = bytes.fromhex(value)
                require(im.at(dest, len(literal)) == literal, 'field name or diagnostic')
                edge['literal'] = literal.decode()
            if rk == 2 and dest not in (0x57a6f70, 0x5616320):
                continue
            require(kind == 'symbol' and names.setdefault(dest, value) == value, 'symbol')
            if rk == 4:
                require(body[off-1] == 0xe8, 'direct')
            edge['symbol'] = value.split('.llvm.')[0]
            if rk == 9:
                require(rel[dest] == SLOTS[dest], 'GOT slot')
                edge['pointee'] = rel[dest]
            if dest == FREE:
                require(value == '_rjem_sdallocx' and body[off-2:off] == b'\xff\x15', 'release')
            elif dest == RESUME:
                require(value == '_Unwind_Resume', 'resume')
            elif dest == 0x579d220:
                require('visit_byte_buf' in value and len(im.body(dest)) == 177, 'cold arm')
            elif dest == 0x1620be0:
                require('parse_internal' in value and len(fs[value][1]) == 2938 and
                        len(im.body(dest)) == 2888, 'parse negative')
            elif dest != VISIT:
                _, b, fx = fs[value]
                t = im.body(SLOTS.get(dest, dest))
                require(len(b) == len(t) and compare(b, t, [m for m, _ in fx])['relocation_qualified'],
                        'helper '+hex(dest))
                edge.update(helper_bytes=len(b), helper_sha256=digest(b))
        rows[va] = dict(start=va, end=im.ends[va], symbol=name, source_body_sha256=digest(body),
                        target_body_sha256=digest(im.body(va)), comparison=stats,
                        relocations=masks, edges=edges)
    rows[WRITE]['source_offset'] = 0
    rows[PARENT]['source_offset'] = len(fs[wrapper][1])
    bodies = fs[wrapper][1] + fs[parent][1]
    doc = dict(target_sha256=R.SHA, records=[rows[WRITE], rows[PARENT]], supporting=[rows[VISIT]],
               caller_edges=callers(fs, parent, im))
    return doc, bodies, fs


def controls(im, dirs):
    standard, *dirs = dirs
    funcs = extract(standard)
    length, calls = variant(funcs)
    require(length == 3888 and [len(funcs[n][1]) for _, n in calls] == [434, 235, 235, 434],
            'inline end')
    print('standard serde, inlined map end', length)
    for folder, label, outer, size, inner in zip(dirs, ['single', 'four', 'six'],
                                                [3639, 3523, 3888], [112, 370, 434],
                                                [None, 1158, 383], strict=True):
        fs = extract(folder)
        parent, calls = variant(fs)
        require(parent == outer, 'variant size')
        candidates = [(n, b, f) for n, (_, b, f) in fs.items()
                      if 'ContentDeserializer' in n and 'deserialize_newtype_struct' in n]
        name, code, refs = next(r for r in candidates if len(r[1]) == size)
        require(not any(len(b) == 434 for _, b, _ in candidates) or size == 434, label)
        if inner:
            require(sum(v == name for _, v in calls) == 2, 'two callers')
            names = [v for _, (k, v) in refs if k == 'symbol' and 'visit_newtype_struct' in v]
            require(len(names) == 3 and len(set(names)) == 1, 'visitor')
            _, b, fx = fs[names[0]]
            require(len(b) == inner, 'visitor size')
            if size == 434:
                require(compare(code, im.body(WRITE), [m for m, _ in refs])['relocation_qualified'], 'six')
            else:
                require(compare(b, im.body(VISIT), [m for m, _ in fx])['relocation_qualified'], 'four')
        print(label, parent, size, inner, digest(code))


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
    doc, body, fs = measure(first, im, rel)
    again, other, _ = measure(repeat, im, rel)
    require(doc == again and body == other, 'repeat')
    for source, dest in doc['caller_edges']:
        print('caller', hex(source), 'to', hex(dest))
    for row in doc['records'] + doc['supporting']:
        va, name = row['start'], row['symbol']
        print(hex(va), hex(row['end']), row['comparison']['raw_equal_bytes'], 'raw',
              row['comparison']['non_relocation_bytes'], 'fixed', len(row['edges']), 'fields')
        mutate(im, row, fs[name][1])
    print('Both builds agree. All extent and single-byte mutations rejected.')
    for row in doc['records'] + doc['supporting']:
        va, name = row['start'], row['symbol']
        path = fs[name][0]
        frame.unwind(im, path, name, va)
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
    windows = []
    for i, (row, (start, size, label)) in enumerate(zip(records, [
            (WRITE, 434, 'serde ContentDeserializer for the VoteJail timestamp'),
            (PARENT, 3561, 'serde VariantDeserializer for VoteJail with owned Content')], strict=True)):
        require(row['start'] == start and row['end'] == start + size, 'scope')
        windows.append(dict(
            id=WINDOW_PREFIX+format(start, 'x'), component='foundation', dependency='vendored-crates',
            target='node115', start=start, end=row['end'], target_body_sha256=row['target_body_sha256'],
            label=label, boundary_basis='Whole FDE and STT_FUNC, equal CFI rows and raw LSDA',
            source_kind='serde 1.0.229 with MapDeserializer::end outlined and nested timestamp types',
            source=dict(path=source, encoding='binary', offset=row['source_offset'],
                        body_sha256=row['source_body_sha256']),
            evidence=proof, relocations=dict(path=proof, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={source: bodies_sha, proof: census_sha})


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
