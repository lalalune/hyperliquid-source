"""RE-005 #3912. TemplateId in named outcome instance, node 115."""
import argparse
from collections import Counter
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
REL = 'research/work-items/RE-005-named-outcome-493b470'
WINDOW_PREFIX = 'node115-aw-named-outcome-'
BASE = runpy.run_path('research/work-items/RE-005-action-reader-4d8bd80/census.py')
R = BASE['R']
from byte_progress import compare, digest, load_registry, require
from byte_windows_io import replace_windows
import register_census_delta

START, SIZE = 0x493b470, 7630
PARENTS = {0x49c9410: [0x2ad, 0x12bd], 0x58cc440: [0xdc]}


def frame(blob, start):
    row, = [r for r in R.eh_frame_records(blob)[1] if r['start'] == start]
    require(row['end'] == start + SIZE, 'FDE size')

    def read(section, addr, size):
        s, = [s for s in R.sections(blob) if s['name'] == section]
        delta = addr - s['address']
        require(0 <= delta <= s['size'] - size, section)
        off = s['offset'] + delta
        return blob[off:off+size]

    read('.text', start, SIZE)
    cie = read('.eh_frame', row['cie'], 32)
    length, = struct.unpack('<I', read('.eh_frame', row['fde'], 4))
    fde = read('.eh_frame', row['fde'], 4+length)
    lsda = read('.gcc_except_table', row['lsda'], 176)
    require(cie[:4] == struct.pack('<I', 28) and cie[9:14] == b'zPLR\0' and
            cie[18] == 155 and cie[23:25] == b'\x1b\x1b' and fde[16] == 4, 'unwind encoding')
    require(lsda[:7] == bytes.fromhex('ff9bac0101a701'), 'LSDA call site table')
    return dict(cie_prefix=cie[:19].hex(), cie_suffix=cie[23:].hex(),
                cfi=fde[21:].hex(), lsda=lsda.hex())


def imports(im):
    with R.NODE.open('rb') as stream:
        elf = ELFFile(stream)
        dyn = elf.get_section_by_name('.dynsym')
        for section, kind, slot, name in [('.rela.dyn', 6, 0x64df508, 'memcpy'),
                                          ('.rela.plt', 7, 0x64ee178, '_Unwind_Resume')]:
            r, = [r for r in elf.get_section_by_name(section).iter_relocations() if r['r_offset'] == slot]
            require(r['r_info_type'] == kind and r['r_addend'] == 0 and
                    dyn.get_symbol(r['r_info_sym']).name == name, name)
    require(im.at(0x63f0a50, 2) == b'\xff\x25' and im.operand(0x63f0a50, 2) == 0x64ee178, 'PLT')


LINKS = {
    0x635de30: ('jemalloc-source-link', 84307),
    0x5248280: ('collections-peer-relocations', 503569),
    0x585af80: ('wave20-alloc-drop-link', 250286),
    0x16815e0: ('std-float-link', 6707),
    0x1680cab: ('sysroot-call-link', 3181),
    0x1681da0: ('p256-keccak-sha2-link', 0),
    0x1681e40: ('p256-keccak-sha2-link', 25),
    0x5c4f180: ('json-serde-format-link', 79),
}


def witness(im, dest):
    target = im.body(dest)
    if dest == 0x5616320:
        path = Path('research/work-items/RE-009-node115-abci-hash-batch-identity')
        doc = json.loads((path/'core-compiled.json').read_bytes())
        r = doc['records'][4]
        require(doc['target_sha256'] == R.SHA and r['start'] == dest, 'Display')
        code = (path/'core-bodies.bin').read_bytes()[470:489]
        require(digest(code) == r['source_body_sha256']
                and compare(code, target, r['relocations'])['relocation_qualified'], 'Display')
        return path.name
    folder, begin = LINKS[dest]
    path = Path('research/work-items/RE-002-node115-'+folder)
    blob = 'placed.bin' if dest == 0x5248280 else 'linked-code.bin'
    require((path/blob).read_bytes()[begin:begin+len(target)] == target, hex(dest))
    return path.name


def alternate(im, folder, size):
    objects = R.read_objects(folder/R.TRIPLE/'release/deps')
    funcs = {n: (b, f) for n, b, f in objects}
    fields, = [f for n, b, f in objects if 'any_inner' in n and qualified((b, f), im.body(START))]
    ids = [v for g, (k, v) in fields if g['offset'] in (1623, 2580)]
    require(len(ids) == 2 and ids[0] == ids[1], 'TemplateId calls')
    require(len(funcs[ids[0]][0]) == size != len(im.body(0x479b240)), 'negative')
    print('qualified outer reader, rejected TemplateId helper', size, 'vs 579')


def qualified(fn, body):
    return len(fn[0]) == len(body) and compare(fn[0], body, [g for g, _ in fn[1]])['relocation_qualified']


def examine(im, folder, control=False):
    release = folder/R.TRIPLE/'release'
    exe = release/'direct'
    objects = R.read_objects(release/'deps')
    funcs = {n: (b, f) for n, b, f in objects}
    target = im.body(START)
    choices = [(n, b, f) for n, b, f in objects if 'any_inner' in n and b[:30] == target[:30]]
    sizes = sorted(len(b) for n, b, f in choices)
    print('reader extents', sizes)
    if control:
        require(SIZE not in sizes and len(sizes) == 2, 'control')
        return
    require(sizes == [7625, SIZE], 'candidates')
    name, code, fields = next(x for x in choices if len(x[1]) == SIZE)
    require(qualified(funcs[name], target), 'reader')
    addr, = [int(p[0], 16) for line in subprocess.check_output(['nm', '-S', exe], text=True).splitlines()
             if len(p := line.split()) == 4 and p[3] == name and int(p[1], 16) == SIZE and p[2] in ('t', 'T')]
    linked = exe.read_bytes()
    unwind = frame(im.data, START)
    require(unwind == frame(linked, addr), 'frame mismatch')
    sections = [s for s in R.sections(linked) if s['address'] and s['type'] != 8]

    def read(pos, length):
        section, = [s for s in sections if s['address'] <= pos and pos+length <= s['address']+s['size']]
        at = pos-section['address']+section['offset']
        return linked[at:at+length]

    rela, = [s for s in sections if s['name'] == '.rela.dyn']
    pointers = {p: v for p, k, v in struct.iter_unpack('<QQq', read(rela['address'], rela['size'])) if k == 8}
    for parent, offsets in PARENTS.items():
        match, = [n for n, b, f in objects if [g['offset'] for g, (_, v) in f if v == name] == offsets
                  and qualified((b, f), im.body(parent))]
        for i in offsets:
            require(im.at(parent+i-1, 1) == b'\xe8' and im.operand(parent, i) == START, 'caller')
    require(any('UnvalidatedNamedOutcomeTemplateInstance' in n and len(b) == 7
                and any(v == name for g, (_, v) in f) for n, b, f in objects), 'derive')
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    boundaries = {i.address for i in cs.disasm(target, 0)}
    ops = []
    for g, (kind, arg) in fields:
        i = g['offset']
        dest = im.operand(START, i)
        local = addr+i+4+struct.unpack('<i', read(addr+i, 4))[0]
        row = dict(offset=i, kind=kind, destination=dest)
        require(g['width'] == 4 and code[i:i+4] == bytes(4), 'object relocation')
        if kind == 'table':
            count, addend = {138: (225,-4), 200: (18,896), 467: (225,968), 770: (18,1868)}[i]
            entries = arg[:count]
            require(g['addend'] == addend and R.refers(im, START, i, ('table', entries)), 'dispatch')
            require(len(entries) == count and set(entries) <= boundaries, 'instruction starts')
            row['entries'] = entries
        elif kind in ('bytes', 'strings'):
            require(R.refers(im, START, i, (kind, arg)), 'literal')
            if i in (1618, 2559):
                require(bytes.fromhex(arg) == b'TemplateId' and dest == 0x929a26, 'id')
            row['value'] = arg
        elif kind == 'data':
            if dest == 0x64978f8:
                require(read(local, 24) == im.at(dest, 24) == struct.pack('<QQQ', 0, 16, 8), 'vtable')
                require(im.pointers[dest+24] == 0x5c4f180 and local+24 in pointers, 'method')
                row.update(method=0x5c4f180, witness=witness(im, 0x5c4f180), status='vtable header and linked method')
            elif dest == 0x6497718:
                require(read(local+8, 16) == im.at(dest+8, 16), 'io error layout')
                require(read(pointers[local], 27) == im.at(im.pointers[dest], 27)
                        == b'failed to fill whole buffer', 'io error')
                row['status'] = 'io error'
            else:
                _, size, line, col = struct.unpack('<QQII', im.at(dest, 24))
                _, n, l, c = struct.unpack('<QQII', read(local, 24))
                require(im.at(im.pointers[dest], size).endswith(b'/rmp-serde/src/decode.rs')
                        and read(pointers[local], n).endswith(b'/rmp-serde/src/decode.rs')
                        and (line, col) == (l, c), 'location')
                row.update(line=line, column=col, status='decode.rs')
        else:
            require(kind == 'symbol' and g['kind'] in (2, 4, 9), 'symbol')
            row['symbol'] = R.short(arg)
            if g['kind'] == 9:
                dest = im.pointers[dest]
                row['pointee'] = dest
            if dest == 0x63f0a50:
                require(arg == '_Unwind_Resume', 'PLT')
                row['status'] = 'import'
            else:
                actual = im.body(dest)
                row.update(size=len(actual), target_sha256=digest(actual))
                if arg in funcs and qualified(funcs[arg], actual):
                    row.update(status='same build', object_sha256=digest(funcs[arg][0]))
                else:
                    row.update(status='separate', witness=witness(im, dest))
                if i in (1623, 2580):
                    require('deserialize_newtype_struct' in arg and dest == 0x479b240
                            and len(actual) == 579 and row['status'] == 'same build', 'TemplateId decoder')
        ops.append(row)
    masks = [g for g, _ in fields]
    raw = compare(code, target, masks)
    print('symbols', dict(Counter(o['status'] for o in ops if o['kind'] == 'symbol')))
    print('TemplateId at 0x929a26, both calls qualify at 0x479b240')
    print(hex(START), hex(START+SIZE), raw['raw_equal_bytes'], 'raw', raw['non_relocation_bytes'],
          'fixed', len(fields), 'fields, CFI and LSDA equal')
    row = dict(start=START, end=START+SIZE, symbol=R.short(name), parents=PARENTS, source_offset=0,
               source_body_sha256=digest(code), target_sha256=digest(target), comparison=raw,
               relocations=masks, operands=ops, unwind=unwind)
    return dict(target_sha256=R.SHA, records=[row]), code


def controls(im, doc, code):
    row, = doc['records']
    fields = row['relocations']
    fixed = set(range(SIZE)) - {f['offset']+j for f in fields for j in range(4)}
    target = im.body(START)

    def valid(body):
        return (len(body) == SIZE and all(body[j] == code[j] for j in fixed)
                and all(START+o['offset']+4+struct.unpack_from('<i', body, o['offset'])[0]
                        == o['destination'] for o in row['operands']))

    require(valid(target) and not valid(target[:-1]) and not valid(target+b'\0'), 'bounds')
    for j in range(SIZE):
        changed = bytearray(target)
        changed[j] ^= 1
        require(not valid(changed), 'mutation')
    for j in range(len(fields)):
        require(not compare(code, target, fields[:j]+fields[j+1:])['relocation_qualified'], 'omitted')
    for switch in (o for o in row['operands'] if o['kind'] == 'table'):
        for i in range(len(switch['entries'])):
            wrong = switch['entries'].copy()
            wrong[i] += 1
            require(not R.refers(im, START, switch['offset'], ('table', wrong)), 'shifted switch')
    print('Rejected +/-1 extents, 7630 XOR-1 mutations, 97 omitted fields and 486 shifted cases')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('root', type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    im = R.Image(R.NODE.read_bytes())
    imports(im)
    print('RE-005 #3912 node #115 Linux x86-64', R.SHA)
    doc, code = examine(im, args.root/'direct')
    require((doc, code) == examine(im, args.root/'directrepeat'), 'builds differ')
    examine(im, args.root/'stock', control=True)
    alternate(im, args.root/'repeat', 966)
    alternate(im, args.root/'collection', 905)
    controls(im, doc, code)
    for filename, data in [('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()), ('bodies.bin', code)]:
        path = HERE/filename
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, filename)
        print(filename, digest(data))
    if args.register:
        register()


def build_delta(records, bodies_sha, census_sha):
    source, proof = REL+'/bodies.bin', REL+'/census.json'
    row, = records
    require(row['start'] == START and row['end'] == START+SIZE, 'scope')
    window = dict(
        id=WINDOW_PREFIX+'493b470', component='action-wire', dependency='vendored-crates',
        target='node115', start=START, end=START+SIZE, target_body_sha256=row['target_sha256'],
        label='rmp_serde::any_inner for UnvalidatedNamedOutcomeTemplateInstance',
        boundary_basis='Whole .text FDE, linked symbol extent, CFI and LSDA',
        source_kind='Rust rmp-serde 1.3.0 with RE-010 Action reader and TemplateId',
        source=dict(path=source, encoding='binary', offset=0, body_sha256=row['source_body_sha256']),
        evidence=proof, relocations=dict(path=proof, pointer=['records', 0, 'relocations']))
    return dict(windows=[window], evidence_sha256={source: bodies_sha, proof: census_sha})


# Shard adapter from RE-005-outcome-eq-4e0a200.
def register():
    require(HERE == ROOT/REL, 'packet path')
    records = json.loads((HERE/'census.json').read_bytes())['records']
    shard_path = ROOT/'research/byte-windows/dep-vendored-crates-06.json'
    index = ROOT/'research/byte-windows.json'
    # Use the existing registrar with the owning shard as its inline list.
    # First check overlaps against the complete live index.
    for w in load_registry(ROOT)['windows']:
        if w['target'] == 'node115' and not w['id'].startswith(WINDOW_PREFIX):
            for row in records:
                require(w['end'] <= row['start'] or w['start'] >= row['end'], w['id'])
    shard = json.loads(shard_path.read_bytes())
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        scratch = Path(tmp)
        folder = scratch/REL
        folder.mkdir(parents=True)
        for name in ('census.py', 'census.json', 'bodies.bin'):
            (folder/name).symlink_to(HERE/name)
        path = scratch/'research/byte-windows.json'
        path.write_text(json.dumps(dict(shard, evidence_sha256={}), sort_keys=True))
        previous = register_census_delta.ROOT
        try:
            register_census_delta.ROOT = scratch
            register_census_delta.register(folder)
        finally:
            register_census_delta.ROOT = previous
        result = json.loads(path.read_bytes())
    shard['windows'] = result['windows']
    shard_path.write_text(json.dumps(shard, separators=(',', ':'), ensure_ascii=False, sort_keys=True)+'\n')
    pins = json.loads(index.read_bytes())['evidence_sha256']
    replace_windows(ROOT, {}, {**pins, **result['evidence_sha256']})


if __name__ == '__main__':
    main()
