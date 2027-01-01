"""RE-005 #3912. Strict Content decoding of ValidatorL1VoteAction::ModifyAqav2."""
import argparse
import io
from functools import lru_cache
import tempfile
import subprocess
import struct
import json
from pathlib import Path
import sys

from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
REL = 'research/work-items/RE-005-i3912-modify-aqav2'
WINDOW_PREFIX = 'node115-aw-modify-aqav2-'
BASE = ROOT/'research/work-items'
sys.path.insert(0, str(BASE/'RE-005-i3912-settlement-iterator'))
sys.path.insert(0, str(ROOT/'tools'))
from byte_windows_io import replace_windows
import register_census_delta
from census import R, frame, operands
from byte_progress import require, compare, digest, load_registry


START, CALLER, STR, BYTES, ERROR = 0x57978c0, 0x50b9210, 0x50ba750, 0x50ba3e0, 0x47d2c90
KEYS = ['token', 'technicalStaker', 'treasuryStaker', 'treasuryEvmAddress', 'evmRebalanceContract']
SLOTS = {0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab, 0x64df508: 'memcpy',
         0x64df520: 0x1681da0, 0x64df770: 0x1680bd0, 0x64dfed0: 0x5c4f380}
VTABLES = {0x64a0ea0: 0x5c4f180, 0x64ac240: 0x5c4f180, 0x64adb10: 0x50d9320, 0x64b01c0: 0x5c4ef80}
SLICES = {0x64a10a0: KEYS, 0x64a1260: ['field index 0 <= i < 5'], 0x64af220: ['struct variant'],
          0x64b00f8: ['struct variant ValidatorL1VoteAction::ModifyAqav2 with 5 elements']}
LOCATIONS = {0x64b0190: (1641, 21), 0x64b0240: (1716, 31)}
TABLES = {0x9311b8: 15, 0x9311f4: 5, 0x931208: 5, 0x93121c: 5}
DESTS = [
    0x64b00f8, 0x64ac240, 0x47d2d20, 0x59d1370, 0x9311b8, 0x931208, 0x50ba750, 0x50ba3e0,
    0x50ba3e0, 0x9311f4, 0x50ba750, 0x64df4a0, 0x57aa810, 0x93121c, 0x5742ca0, 0x5744a70,
    0x57407d0, 0x5744a70, 0x57407d0, 0x64adb10, 0x57ae710, 0x64a1260, 0x64a0ea0, 0x64dfed0,
    0x57a6f70, 0x446a6b, 0x4892290, 0x64a1260, 0x64a0ea0, 0x64dfed0, 0x57a6f70, 0x446a6b,
    0x4892290, 0x5742ca0, 0x57407d0, 0x57407d0, 0x5744a70, 0x5744a70, 0x64df508, 0x59d1370,
    0x64df508, 0x934e32, 0x5616320, 0x4325c4, 0x4892290, 0x934e41, 0x5616320, 0x4325c4,
    0x4892290, 0x934e4f, 0x5616320, 0x4325c4, 0x4892290, 0x934e61, 0x5616320, 0x4325c4,
    0x4892290, 0x931cbf, 0x5616320, 0x4325c4, 0x4892290, 0x64df508, 0x57ae650, 0x64df508,
    0x59d56b0, 0x57aa810, 0x57acb60, 0x93506c, 0x64b0240, 0x64df770, 0x64af220, 0x64ac240,
    0x64dfed0, 0x57a6f70, 0x44f07a, 0x4892290, 0x57ae540, 0x64af220, 0x64ac240, 0x64dfed0,
    0x57a6f70, 0x44f07a, 0x4892290, 0x57aa810, 0x934e41, 0x5616320, 0x43351a, 0x4892290,
    0x931cbf, 0x5616320, 0x43351a, 0x4892290, 0x934e4f, 0x5616320, 0x43351a, 0x4892290,
    0x934e61, 0x5616320, 0x43351a, 0x4892290, 0x934e32, 0x5616320, 0x43351a, 0x4892290,
    0x64b0190, 0x64df520, 0x64b01c0, 0x47d2d20, 0x57acb60, 0x57acb60, 0x57aa810, 0x57acb60,
    0x64df4a0, 0x57aa810, 0x64df4c0, 0x59d1370, 0x64df4c0, 0x57aa810, 0x64df4c0, 0x57aa810,
    0x57aa810, 0x64df4c0, 0x57ad400, 0x57aa810, 0x63f0a50, 0x64df4c0, 0x64df4c0,
]

def dynamic():
    with R.NODE.open('rb') as f:
        obj = ELFFile(f)
        table = obj.get_section_by_name('.rela.dyn')
        symbols = obj.get_section(table['sh_link'])
        return {r['r_offset']: r['r_addend'] if r['r_info_type'] == 8 else symbols.get_symbol(r['r_info_sym']).name
                for r in table.iter_relocations() if r['r_info_type'] in (6, 8)}


def extract(folder):
    return {n: (p, b, f) for p in sorted(folder.glob('vote.*.o')) for n, b, f in R.read_object(p)[0]}

def object_file(path):
    return ELFFile(io.BytesIO(path.read_bytes()))



def primary(fs):
    name, = [n for n, (_, b, refs) in fs.items() if 'VariantDeserializer' in n and 'struct_variant' in n
             and all(any(k == 'bytes' and v == key.encode().hex() for _, (k, v) in refs) for key in KEYS)]
    return name


def measure(folder, im, rel):
    fs = extract(folder)
    data, facts, names = {}, {}, {}
    names[START] = primary(fs)

    @lru_cache(None)
    def shared(name):
        candidates = []
        for path in folder.glob('vote.*.o'):
            raw = path.read_bytes()
            if name.encode()+b'\0' not in raw:
                continue
            elf = ELFFile(io.BytesIO(raw))
            for sym in elf.get_section_by_name('.symtab').get_symbol_by_name(name) or []:
                if sym['st_shndx'] != 'SHN_UNDEF':
                    candidates.append((elf, sym))
        require(len(candidates) == 1, 'shared definition')
        return candidates[0]

    def section(obj, sym):
        if sym['st_shndx'] == 'SHN_UNDEF':
            obj, sym = shared(sym.name)
        return obj, obj.get_section(sym['st_shndx']), sym['st_value'], sym['st_size']

    def body(va, name):
        require(names.setdefault(va, name) == name, 'distinct names for '+hex(va))
        path, b, fields = fs[name]
        masks = [m for m, _ in fields]
        target = im.body(va)
        require(len(b) == len(target), 'extent '+hex(va))
        result = compare(b, target, masks)
        require(result['relocation_qualified'], 'fixed bytes '+hex(va))
        facts[va] = dict(start=va, end=im.ends[va], symbol=name.split('.llvm.')[0],
                         source_body_sha256=digest(b), target_body_sha256=digest(target),
                         comparison=result, relocations=masks)

    def constant(va, obj, sym):
        src, sec, start, size = section(obj, sym)
        raw = sec.data()[start:start+size] if size else sec.data()[start:]
        table = src.get_section_by_name('.rela'+sec.name)
        if table is None:
            require(raw and raw == im.at(va, len(raw)), 'literal '+hex(va))
            return
        require(start == 0 and len(raw) == sec.data_size, 'structured constant')
        target = im.at(va, len(raw))
        entries = list(table.iter_relocations())
        offsets = [r['r_offset'] for r in entries]
        syms = src.get_section(table['sh_link'])
        for r in entries:
            off = r['r_offset']
            require(r['r_info_type'] == 1 and not r['r_addend'] and raw[off:off+8] == bytes(8),
                    'R_X86_64_64')
            pointed = rel[va+off]
            item = syms.get_symbol(r['r_info_sym'])
            if va in VTABLES:
                require(offsets == [24] and len(raw) == 32 and VTABLES[va] == pointed, 'method slot')
                body(pointed, item.name)
                continue
            _, literal, pos, _ = section(src, item)
            if va in LOCATIONS:
                require(offsets == [0] and len(raw) == 24, 'source location')
                n, line, col = struct.unpack('<QII', raw[8:])
                length, y, x = struct.unpack('<QII', target[8:])
                require((line, col) == (y, x) == LOCATIONS[va] and
                        literal.data()[pos:pos+n].endswith(b'/serde/src/private/de.rs') and
                        im.at(pointed, length).endswith(b'/serde/src/private/de.rs'), 'location path')
            else:
                n, = struct.unpack_from('<Q', raw, off+8)
                text = literal.data()[pos:pos+n]
                require(len(text) == n and im.at(pointed, n) == text, 'pointed text')
                require(offsets == list(range(0, 16*len(SLICES[va]), 16)) and
                        text == SLICES[va][off//16].encode(), 'field or expectation')
        if va not in LOCATIONS:
            require(raw == target, 'object data '+hex(va))
        data[va] = [rel[va+i] for i in offsets]

    name = names[START]
    body(START, name)
    path, code, refs = fs[name]
    obj = object_file(path)
    edges = []
    for (m, (kind, value)), (mask, sym), dest in zip(refs, operands(obj, name), DESTS, strict=True):
        off = m['offset']
        rk = 9 if dest in SLOTS else 4 if dest == 0x63f0a50 or code[off-1] == 0xe8 else 2
        addend = dest-0x9311b8-4 if dest in TABLES else -4
        require(m == mask == dict(offset=off, width=4, kind=rk, addend=addend)
                and code[off:off+4] == bytes(4) and im.operand(START, off) == dest, 'operand '+str(off))
        edge = dict(offset=off, destination=dest)
        edges.append(edge)
        if dest in SLOTS:
            require(rel[dest] == SLOTS[dest] and kind == 'symbol', 'dynamic slot')
            edge['pointee'] = rel[dest]
            if dest in (0x64df4a0, 0x64df508):
                require(value == ('memcpy' if dest == 0x64df508 else '_rjem_sdallocx'), 'runtime')
            else:
                body(rel[dest], value)
        elif dest == 0x63f0a50:
            require(value == '_Unwind_Resume', 'resume')
        elif dest in im.ends:
            require(kind == 'symbol', 'callee')
            body(dest, value)
        elif dest in TABLES:
            count = TABLES[dest]
            words = struct.unpack('<'+str(count)+'i', im.at(dest, count*4))
            require(kind == 'table' and [dest+i-START for i in words] == value[:count] and
                    all(0 <= x < len(code) for x in value[:count]), 'switch')
            edge['jumps'] = value[:count]
        elif kind == 'bytes':
            literal = bytes.fromhex(value)
            require(im.at(dest, len(literal)) == literal, 'literal')
            edge['literal'] = literal.decode()
        else:
            constant(dest, obj, sym)

    # The exact caller also identifies which struct variant was compiled.
    caller, = [n for n, (_, _, fields) in fs.items() if any(k == 'symbol' and v == name
               for _, (k, v) in fields)]
    body(CALLER, caller)
    _, cb, cf = fs[caller]
    off = 0x50b944c + 1 - CALLER
    require('ValidatorL1VoteAction' in caller and cb[off-1] == 0xe8 and
            (dict(offset=off, kind=4, addend=-4, width=4), ('symbol', name)) in cf and
            im.operand(CALLER, off) == START, 'inbound call')

    for va, offset, method in [(STR, 273, 'visit_str'), (BYTES, 784, 'visit_bytes')]:
        n = names[va]
        require(method in n, 'key visitor')
        path, b, f = fs[n]
        obj = object_file(path)
        found = set()
        for (m, (k, v)), (mask, sym) in zip(f, operands(obj, n), strict=True):
            require(mask == m, 'visitor field')
            dest = im.operand(va, m['offset'])
            if dest == 0x64a10a0:
                constant(dest, obj, sym)
                found.add('keys')
            if m['offset'] == offset:
                require(k == 'symbol' and 'unknown_field' in v and dest == ERROR and
                        m['kind'] == 4 and b[offset-1] == 0xe8, 'strict field error')
                body(ERROR, v)
                found.add('unknown_field')
        require(found == {'keys', 'unknown_field'}, 'key check')
    # A nearby diagnostic has the same instructions but different literals.
    _, err, fields = fs[names[ERROR]]
    literals = [(m['offset'], bytes.fromhex(v)) for m, (k, v) in fields if k == 'bytes']
    require([off for off, _ in literals] == [45, 106], 'two field templates')
    for (off, value), dest in zip(literals, [0x444c91, 0x443106], strict=True):
        require(im.operand(ERROR, off) == dest and im.at(dest, len(value)) == value
                and b'unknown field' in value, 'field template')
    twin = 0x47d2d80
    require(len(err) == len(im.body(twin)) and
            compare(err, im.body(twin), [m for m, _ in fields])['relocation_qualified'] and
            all(b'unknown variant' in im.at(im.operand(twin, off), 24) for off, _ in literals),
            'variant twin')
    require(set(data) == set(SLICES) | set(VTABLES) | set(LOCATIONS), 'data complete')
    row = facts.pop(START)
    row.update(source_offset=0, edges=edges)
    doc = dict(target_sha256=R.SHA, records=[row], supporting=[facts[a] for a in sorted(facts)],
               data={hex(a): data[a] for a in sorted(data)})
    return doc, code, fs, names


def controls(im, folders):
    for label, folder in zip(['permissive', 'four'], folders, strict=True):
        fs = extract(folder)
        _, b, fields = fs[primary(fs)]
        visitors = [(n, len(fs[n][1])) for n in dict.fromkeys(v for m, (k, v) in fields
                    if k == 'symbol' and ('visit_str' in v or 'visit_byte' in v))]
        sizes = sorted(length for _, length in visitors)
        print(label, len(b), sizes, digest(b))
        if label == 'permissive':
            require(len(b) == 6268 and sizes == [264, 729], 'permissive control')
            require(all('unknown_field' not in v for n, _ in visitors for m, (k, v) in fs[n][2]
                        if k == 'symbol'), 'permissive helpers')
        else:
            require(len(b) == 5733 and sizes == [282, 867] and
                    compare(b, im.body(START), [m for m, _ in fields])['relocation_qualified'],
                    'caller-only false positive')


def mutate(im, row, code):
    a = row['start']
    fields = row['relocations']

    def accepted(b):
        return len(b) == len(code) and compare(code, b, fields)['relocation_qualified'] and all(
            a+f['offset']+4+struct.unpack_from('<i', b, f['offset'])[0] == dest
            for f, dest in zip(fields, DESTS, strict=True))

    b = im.body(a)
    require(accepted(b) and not accepted(b[:-1]) and not accepted(b+b'\0'), 'extent control')
    for i in range(len(b)):
        changed = bytearray(b)
        changed[i] ^= 1
        require(not accepted(changed), 'mutation')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('builds', nargs=4, type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    require(__debug__ and len({d.resolve() for d in args.builds}) == 4, 'distinct builds')
    im, rel = R.Image(R.NODE.read_bytes()), dynamic()
    print('Linux x86-64 node #115', R.SHA)
    first, repeat, *others = args.builds
    doc, body, fs, names = measure(first, im, rel)
    again, other, _, _ = measure(repeat, im, rel)
    require(doc == again and body == other, 'repeat')
    for row in doc['records'] + doc['supporting']:
        va = row['start']
        print(hex(va), hex(row['end']), row['comparison']['raw_equal_bytes'], 'raw',
              row['comparison']['non_relocation_bytes'], 'fixed', len(row['relocations']), 'fields')
    mutate(im, doc['records'][0], body)
    print('0x47d2c90 matches both unknown field templates. Rejected 0x47d2d80 by data.')
    print('Repeat agrees. Rejected both extent controls and every byte mutation.')
    for va in (START, STR, BYTES):
        n = names[va]
        frame.unwind(im, fs[n][0], n, va)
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
    require(row['start'] == START and row['end'] == START+5733, 'scope')
    window = dict(id=WINDOW_PREFIX+'57978c0', component='foundation', dependency='vendored-crates', target='node115',
                  start=START, end=row['end'], target_body_sha256=row['target_body_sha256'],
                  label='serde VariantDeserializer for strict ModifyAqav2',
                  boundary_basis='Whole FDE and STT_FUNC, equal CFI rows and raw LSDA',
                  source_kind='serde 1.0.229 with scratch map-end outline and strict ValidatorL1VoteAction',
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
