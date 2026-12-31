"""RE-005 #3912. Box<Action> under MultiSigPayload, node 115."""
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
REL = 'research/work-items/RE-005-boxed-action-4d3f940'
WINDOW_PREFIX = 'node115-aw-boxed-action-'
BASE = runpy.run_path('research/work-items/RE-005-action-reader-4d8bd80/census.py')
R = BASE['R']
from byte_progress import compare, digest, load_registry, require
from byte_windows_io import replace_windows
import register_census_delta

START, SIZE = 0x4d3f940, 11058
PARENT, SITES = 0x5707dd0, [0x57083f6, 0x5708608]
BOX = 'alloc..boxed..Box$LT$T$GT$$GT$11deserialize'
GOT = {
    0x64df480: (0x6355830, '_rjem_malloc', 'RE-002-node115-jemalloc-source-link/linked-code.bin', 50066),
    0x64df490: (0x141e251, 'handle_alloc_error', 'RE-001-node115-reserve-growth/linked.bin', 19),
    0x64df4c0: (0x1680cab, 'panic_in_cleanup', 'RE-002-node115-sysroot-call-link/linked-code.bin', 3181),
}
for dest, group, index, offset in [(0x56900d0, 'requests', 220, 79064), (0x56f04b0, 'content', 776, 434109)]:
    BASE['SEPARATE'][dest] = (f'research/work-items/RE-002-node115-deps-wave-{group}/census.json',
                              'records', index, offset)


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
    lsda = read('.gcc_except_table', row['lsda'], 32)
    require(cie[:4] == struct.pack('<I', 28) and cie[9:14] == b'zPLR\0' and
            cie[18] == 155 and cie[23:25] == b'\x1b\x1b' and fde[16] == 4, 'unwind encoding')
    require(lsda[:5] == bytes.fromhex('ff9b1d0116'), 'LSDA call site table')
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


def check_call(im, funcs, call, op, arg, kind):
    dest = op['destination']
    op['symbol'] = R.short(arg)
    require((kind, call.bytes[:1]) in [(4, b'\xe8'), (9, b'\xff')], 'call kind')
    if kind == 9:
        require(call.bytes[:2] == b'\xff\x15', 'indirect call')
        if arg == 'memcpy':
            require(dest == 0x64df508, 'memcpy slot')
            op.update(status='import')
            return
        pointee, suffix, path, off = GOT[dest]
        target = im.body(pointee)
        linked = (Path('research/work-items')/path).read_bytes()[off:off+len(target)]
        require(arg.endswith(suffix) and im.pointers[dest] == pointee and linked == target, 'GOT pointee')
        op.update(status='linked', pointee=pointee, linked_sha256=digest(linked), file=path, offset_in_file=off)
    elif arg == '_Unwind_Resume':
        require(dest == 0x63f0a50, 'unwind stub')
        op.update(status='import')
    else:
        body, fields = funcs[arg]
        child = im.body(dest)
        op.update(source_bytes=len(body), source_sha256=digest(body), target_bytes=len(child),
                  target_sha256=digest(child))
        if len(body) == len(child) and compare(body, child, [g for g, _ in fields])['relocation_qualified']:
            op.update(status='same build')
        elif dest in BASE['SEPARATE']:
            op.update(status='separate', witness=BASE['separate'](im, dest))
        else:
            op.update(status='open')


def examine(im, folder, control=False):
    release = folder/R.TRIPLE/'release'
    exe = release/'alt-action-harness'
    objects = R.read_objects(release/'deps')
    funcs = {n: (b, f) for n, b, f in objects}
    choices = [(n, b, f) for n, b, f in objects if BOX in n and len(b) > 9000]
    sizes = sorted(len(b) for n, b, f in choices)
    print('Box reader extents', sizes)
    if control:
        require(10902 in sizes and SIZE not in sizes, 'forced inline control')
        return
    name, code, fields = [(n, b, f) for n, b, f in choices if len(b) == SIZE][0]
    require(sizes == [SIZE, 11132], 'other error type')
    addr, = [int(p[0], 16) for line in subprocess.check_output(['nm', '-S', exe], text=True).splitlines()
             if len(p := line.split()) == 4 and p[3] == name and int(p[1], 16) == SIZE and p[2] in ('t', 'T')]
    unwind = frame(im.data, START)
    require(unwind == frame(exe.read_bytes(), addr), 'frame mismatch')
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    incoming = [i.address for i in cs.disasm(im.body(PARENT), PARENT)
                if i.mnemonic == 'call' and i.op_str == hex(START)]
    require(incoming == SITES and im.ends[PARENT] == 0x5708fbd, 'incoming')
    parent, = [(n, b, [g['offset'] for g, (_, v) in f if v == name])
               for n, b, f in objects if any(v == name for g, (_, v) in f)]
    require('deserialize_struct' in parent[0] and len(parent[2]) == 2, 'compiled caller')
    print('MultiSigPayload caller target', [hex(site+1-PARENT) for site in incoming],
          'compiled', len(parent[1]), [hex(o) for o in parent[2]])
    target = im.body(START)
    ins = list(cs.disasm(target, START))
    boundaries = {i.address for i in ins}
    require(sum(i.size for i in ins) == SIZE, 'decode')
    calls = {i.address+i.size-4-START: i for i in ins if i.mnemonic == 'call'}
    ops = []
    for g, w in fields:
        off, (kind, arg) = g['offset'], w
        dest = im.operand(START, off)
        op = dict(offset=off, destination=dest, kind=kind)
        require(g['width'] == 4 and g['addend'] == -4 and code[off:off+4] == bytes(4), 'field')
        if kind == 'symbol':
            check_call(im, funcs, calls.pop(off), op, arg, g['kind'])
        else:
            require(g['kind'] == 2 and R.refers(im, START, off, w), 'data')
            if kind == 'table':
                require(dest == 0x9136b8 and len(arg) == 92 and arg[79] == 0x20c
                        and all(START+j in boundaries for j in arg), 'switch')
                op['entries'] = arg
            elif kind == 'strings':
                op['labels'] = [bytes.fromhex(s).decode() for s in arg]
            else:
                op['literal'] = bytes.fromhex(arg).decode()
        ops.append(op)
    require(not calls and Counter(o['kind'] for o in ops) ==
            dict(symbol=104, bytes=93, strings=87, table=1), 'fields')
    counts = Counter(o['status'] for o in ops if 'status' in o)
    print('calls', dict(counts))
    gaps = [o['destination'] for o in ops if o.get('status') == 'open']
    print('unmatched', [hex(v) for v in gaps])
    require(set(gaps) == BASE['OPEN'] | {0x4df4e50}, 'call gaps')
    masks = [g for g, _ in fields]
    raw = compare(code, target, masks)
    require(raw['relocation_qualified'] and raw['non_relocation_bytes'] == SIZE-4*len(fields), 'mask')
    print(hex(START), hex(START+SIZE), raw['raw_equal_bytes'], 'raw', raw['non_relocation_bytes'], 'fixed')
    print('93 literals, 87 lists, 92 switch entries, matching CFI and LSDA')
    row = dict(start=START, end=START+SIZE, symbol=R.short(name), frame=unwind, source_offset=0,
               source_body_sha256=digest(code), target_sha256=digest(target), comparison=raw,
               relocations=masks, operands=ops)
    return dict(target_sha256=R.SHA, records=[row]), code


def caller_witness(im, symbol):
    folder = Path('research/work-items/RE-010-alt-action-deserializers')
    doc = json.loads((folder/'comparison.json').read_bytes())
    rec, = [r for r in doc['records'] if r['start'] == PARENT]
    require(doc['target_sha256'] == R.SHA and rec['end'] == im.ends[PARENT], 'parent extent')
    src = doc['sources'][rec['source']]
    off = src['source_offset']
    target = im.body(PARENT)
    raw = (folder/'bodies.bin').read_bytes()[off:off+len(target)]
    require(digest(raw) == src['source_body_sha256'] and
            compare(raw, target, src['relocations'])['relocation_qualified'], 'parent witness')
    sites = []
    for g, w in zip(src['relocations'], src['refers'], strict=True):
        if w == ['symbol', symbol]:
            require(g['kind'] == 4, 'Box reference')
            sites.append(PARENT + g['offset'] - 1)
        if w[0] in ('bytes', 'strings', 'table'):
            require(R.refers(im, PARENT, g['offset'], w), 'parent data')
    require(sites == SITES + [0x570894a] and
            [im.operand(site, 1) for site in sites] == [START, START, 0x4d3f8c0] and
            len(im.body(0x4d3f8c0)) == 113 and im.at(im.operand(0x5708939, 3), 6) == b'action', 'Box calls and distinct third arm')
    print('Separate caller', hex(PARENT), len(raw), 'bytes, Box calls', [hex(x) for x in sites])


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
    switch, = [o for o in row['operands'] if o['kind'] == 'table']
    entries = switch['entries']
    for i in range(len(entries)):
        wrong = entries.copy()
        wrong[i] += 1
        require(not R.refers(im, START, switch['offset'], ('table', wrong)), 'shifted switch')
    print('Rejected +/-1 extents, 11058 XOR-1 mutations, 285 omitted fields and 92 shifted cases')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('root', type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    im = R.Image(R.NODE.read_bytes())
    imports(im)
    print('RE-005 #3912 node #115 Linux x86-64', R.SHA)
    doc, code = examine(im, args.root/'build')
    require((doc, code) == examine(im, args.root/'repeat'), 'builds differ')
    examine(im, args.root/'control', control=True)
    caller_witness(im, doc['records'][0]['symbol'])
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
        id=WINDOW_PREFIX+'4d3f940', component='action-wire', dependency='vendored-crates',
        target='node115', start=START, end=START+SIZE, target_body_sha256=row['target_sha256'],
        label='serde_core Box<Action> deserialization in MultiSigPayload (seven unresolved calls)',
        boundary_basis='Whole .text FDE, linked symbol extent, CFI and LSDA',
        source_kind='Rust serde_core 1.0.229 with RE-010 Action reader and inline hint',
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
