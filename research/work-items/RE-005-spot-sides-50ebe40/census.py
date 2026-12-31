"""RE-005 #3912. SpotDeployAction SideMap in Content."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import tempfile

from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
REL = 'research/work-items/RE-005-spot-sides-50ebe40'
WINDOW_PREFIX = 'node115-aw-spot-sides-50ebe40'
N = runpy.run_path('research/work-items/RE-005-i3912-named-outcomes/census.py')
R = N['R']
from byte_progress import compare, digest, load_registry, require
from byte_windows_io import replace_windows
import register_census_delta

A = 0x50ebe40
TOKEN = 0x50ba9f0
SLOTS = {0x64df480: ('_rjem_malloc', 0x6355830), 0x64df4a0: ('_rjem_sdallocx', 0x635de30),
         0x64df490: ('handle_alloc_error', 0x141e251), 0x64df498: ('handle_error', 0x141e264),
         0x64df4c0: ('panic_in_cleanup', 0x1680cab)}
DIRECT = {TOKEN: 'Unvalidated', 0x5b20290: 'content..Content', 0x50f0be0: 'content..Content',
          0x50f2430: 'content..SerializeSeq', 0x63f0a50: '_Unwind_Resume'}
FIELDS = {A: [0x64df480, TOKEN, TOKEN, 0x5b20290, 0x64df4a0, 0x64df480, 0x91b3d1, 0x64df490,
              0x64df498, 0x50f2430, 0x64df4c0, 0x5b20290, 0x64df4a0, 0x63f0a50, 0x64df4c0,
              0x50f0be0, 0x63f0a50, 0x64df4c0]}


def extract(root):
    fs = {}
    for path in sorted((root/R.TRIPLE/'release/deps').glob('alt_action_harness-*.o')):
        if path.read_bytes()[:4] == b'\x7fELF':
            for name, code, refs in R.read_object(path)[0]:
                fs[name] = path, code, refs
    name, = [n for n, (_, body, _) in fs.items() if 'outcome..SideMap' in n and len(body) == 717]
    return name, fs


def measure(root, im, rel):
    name, fs = extract(root)
    path, code, refs = fs[name]
    masks = [m for m, _ in refs]
    with path.open('rb') as stream:
        assert masks == [m for m, _ in N['operands'](ELFFile(stream), name)]
    stats = compare(code, im.body(A), masks)
    assert stats['relocation_qualified']
    writers = [n for n, (_, body, f) in fs.items() if '..SpotDeployAction$GT$9serialize' in n
               and len(body) == 6483 and any(m['offset'] == 852 and v == name for m, (_, v) in f)]
    assert len(writers) == 2
    for parent in (0x5386ff0, 0x5388950):
        assert im.at(parent+851, 1) == b'\xe8' and im.operand(parent, 852) == A
        for n in writers:
            _, b, f = fs[n]
            assert compare(b, im.body(parent), [m for m, _ in f])['relocation_qualified']
    edges = []
    for (m, (k, v)), dest in zip(refs, FIELDS[A], strict=True):
        off = m['offset']
        kind = 9 if dest in SLOTS else 4 if dest in DIRECT else 2
        assert m == dict(offset=off, kind=kind, width=4, addend=-4)
        assert code[off:off+4] == bytes(4) and im.operand(A, off) == dest
        edge = dict(offset=off, destination=dest)
        edges.append(edge)
        if kind == 2:
            assert k == 'bytes' and bytes.fromhex(v) == im.at(dest, 7) == b'SideMap'
            edge['literal'] = 'SideMap'
            continue
        assert k == 'symbol'
        edge['symbol'] = R.short(v)
        if kind == 9:
            role, resolved = SLOTS[dest]
            assert code[off-2:off] == b'\xff\x15' and role in v and rel[dest] == resolved
            edge['pointee'] = dest = resolved
        else:
            assert code[off-1] == 0xe8 and DIRECT[dest] in v
        if v not in fs:
            assert dest in (0x6355830, 0x635de30, 0x63f0a50)
            continue
        _, child, fields = fs[v]
        target = im.body(dest)
        ok = len(child) == len(target) and compare(child, target, [r for r, _ in fields])['relocation_qualified']
        edge.update(local_sha256=digest(child), local_size=len(child), target_size=len(target), qualified=ok)
        if dest == TOKEN:
            assert ok and len(child) == 253
    record = dict(start=A, end=im.ends[A], symbol=R.short(name), source_offset=0,
                  source_body_sha256=digest(code), target_body_sha256=digest(im.body(A)),
                  comparison=stats, relocations=masks, edges=edges)
    return record, code, path, name


def mutations(im, row, code):
    va = row['start']
    target = im.body(va)

    def accepted(b):
        return (len(b) == len(code) and compare(code, b, row['relocations'])['relocation_qualified']
                and all(va+off+4+struct.unpack_from('<i', b, off)[0] == dest
                        for off, dest in zip([m['offset'] for m in row['relocations']], FIELDS[va], strict=True)))

    assert accepted(target) and not accepted(target[:-1]) and not accepted(target+b'\0')
    for i in range(len(target)):
        b = bytearray(target)
        b[i] ^= 1
        assert not accepted(b)


def unwind(im, path, name):
    # Multiple 717-byte FDEs can occur in the same object. Follow the relocation.
    import subprocess
    e = N['frame'].load('RE-005-node115-error-drop-glue', 'check.py')
    with path.open('rb') as stream:
        obj = ELFFile(stream)
        symbols = obj.get_section_by_name('.symtab')
        fn, = symbols.get_symbol_by_name(name)
        offset, = [r['r_offset'] - 8 for r in obj.get_section_by_name('.rela.eh_frame').iter_relocations()
                   if r['r_info_type'] == 2 and r['r_addend'] == 0 and
                   symbols.get_symbol(r['r_info_sym'])['st_shndx'] == fn['st_shndx']]
    block, = [b for b in e.sh('readelf', '-wF', str(path)).split('\n\n')
              if b.strip().startswith(f'{offset:08x} ') and 'FDE' in b]
    source, = e.fde_rows(block, 0, 717)
    with subprocess.Popen(['readelf', '-wF', R.NODE], stdout=subprocess.PIPE, text=True) as proc:
        capture = False
        lines = []
        for line in proc.stdout:
            if f'pc={A:016x}..{im.ends[A]:016x}' in line:
                capture = True
            if capture:
                lines.append(line)
                capture = bool(line.strip())
        assert proc.wait() == 0
    target, = e.fde_rows(''.join(lines), A, im.ends[A])
    assert source == target and source
    print(len(source)-1, 'equal CFI rows')
    print(e.lsda(str(path), name, A))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('root', type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    require(__debug__, 'assertions required')
    im, rel = R.Image(R.NODE.read_bytes()), N['dynamic']()
    print('RE-005 #3912 Linux x86-64 node #115', R.SHA)
    assert not (args.root/'first').samefile(args.root/'repeat')
    record, code, path, name = measure(args.root/'first', im, rel)
    assert (record, code) == measure(args.root/'repeat', im, rel)[:2]
    doc = dict(target_sha256=R.SHA, records=[record])
    stats = record['comparison']
    print(hex(A), hex(im.ends[A]), stats['raw_equal_bytes'], 'raw',
          stats['non_relocation_bytes'], 'fixed', len(record['edges']), 'fields')
    for a in (0x5386ff0, 0x5388950):
        print(hex(a), hex(a+851), im.at(a+851, 5).hex())
    for edge in record['edges']:
        if 'qualified' in edge:
            print(hex(edge['destination']), edge['local_size'], edge['target_size'], edge['qualified'])
    mutations(im, record, code)
    unwind(im, path, name)
    print('Repeat equal, every byte mutation and both length mutations rejected.')
    n, fs = extract(args.root/'tuple')
    _, control, fields = fs[n]
    delta = compare(control, im.body(A), [r for r, _ in fields])['non_relocation_difference_offsets']
    assert delta
    print('tuple', len(control), digest(control), delta)
    for file, data in [('bodies.bin', code), ('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE/file).write_bytes(data)
        assert (HERE/file).read_bytes() == data
        print(file, digest(data))
    if args.register:
        register(doc['records'])


def build_delta(records, bodies_sha, census_sha):
    source, proof = REL+'/bodies.bin', REL+'/census.json'
    row, = records
    require(row['start'] == A and row['end'] == A+717, 'scope')
    w = dict(id=WINDOW_PREFIX, component='action-wire', target='node115', start=A, end=A+717,
             target_body_sha256=row['target_body_sha256'], label='SideMap of two Unvalidated<Token> values in SpotDeployAction',
             boundary_basis='Whole FDE and STT_FUNC, two matching callers', source_kind='Independent Rust serde derive',
             source=dict(path=source, encoding='binary', offset=0, body_sha256=row['source_body_sha256']),
             evidence=proof, relocations=dict(path=proof, pointer=['records', 0, 'relocations']))
    return dict(windows=[w], evidence_sha256={source: bodies_sha, proof: census_sha})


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
    for component, shard in [('action-wire', 'fp-action-wire')]:
        path = ROOT/'research/byte-windows'/(shard+'.json')
        doc = json.loads(path.read_bytes())
        doc['windows'] = [w for w in doc['windows'] if not w['id'].startswith(WINDOW_PREFIX)]
        doc['windows'].extend(w for w in result['windows'] if w['component'] == component)
        path.write_text(json.dumps(doc, separators=(',', ':'), ensure_ascii=False, sort_keys=True)+'\n')
    pins = json.loads((ROOT/'research/byte-windows.json').read_bytes())['evidence_sha256']
    replace_windows(ROOT, {}, {**pins, **result['evidence_sha256']})


if __name__ == '__main__':
    main()
