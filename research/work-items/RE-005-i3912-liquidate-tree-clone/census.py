"""RE-005 #3912. LiquidateAction's nested tree clone. Run from the checkout root."""
import argparse
import json
from pathlib import Path
import struct
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
REL = 'research/work-items/RE-005-i3912-liquidate-tree-clone'
sys.path.insert(0, str(ROOT/'research/work-items/RE-005-i3912-settlement-iterator'))
from census import R, frame, operands, location
from byte_progress import require, compare, digest, load_registry
from byte_windows_io import replace_windows
import register_census_delta

WINDOW_PREFIX = 'node115-aw-liquidate-tree-'
START, END = 0x5227830, 0x5227daa
EXPECTED = [
    START, 0x64df480, 0x522b500, START, 0x64df480, 0x64df480, 0x522b500,
    0x649a4c8, 0x9133ab, 0x4585c0, 0x649a4e0, 0x64df730, 0x64a3eb8, 0x64df830,
    0x4585c0, 0x649a4b0, 0x64df730, 0x64a3eb8, 0x64df830, 0x64df490, 0x64a3ea0,
    0x64df830, 0x64df490, 0x649a4f8, 0x64df830, 0x64df490, 0x51af530, 0x64df4a0,
    0x51af530, 0x524e320, 0x5246570, 0x64df4c0, 0x524e320, 0x5246570, 0x63f0a50,
    0x64df4c0, 0x64df4c0,
]
CLEANUP = {0x51af530: (730, 139), 0x524e320: (730, 139), 0x5246570: (206, 901)}
ALLOC = {'_rjem_malloc': 0x6355830, '_rjem_sdallocx': 0x635de30}


def extract(folder):
    funcs = {n: (p, b, f) for p in sorted(folder.glob('*.o'))
             for n, b, f in R.read_object(p)[0]}
    outer, = [n for n, (_, b, _) in funcs.items() if 'clone_subtree' in n and len(b) > 1000]
    caller, = [n for n in funcs if 'clone17..Liquidate$' in n and '5clone17h' in n]
    _, parent, edges = funcs[caller]
    require(any(ref == ('symbol', outer) and f['offset'] == 132 for f, ref in edges), 'caller edge')
    return funcs, outer, len(parent)


def dynamic():
    relative, imports = {}, {}
    with R.NODE.open('rb') as fh:
        elf = ELFFile(fh)
        dyn = elf.get_section_by_name('.dynsym')
        for section in ('.rela.dyn', '.rela.plt'):
            for r in elf.get_section_by_name(section).iter_relocations():
                if r['r_info_type'] == 8:
                    relative[r['r_offset']] = r['r_addend']
                elif r['r_info_type'] in (6, 7):
                    imports[r['r_offset']] = dyn.get_symbol(r['r_info_sym']).name
    return relative, imports


def cleanup_witness(im, addr):
    # Check the independent unplaced excerpts, never linked-code.bin.
    family = 'residual-folds' if addr == 0x5246570 else 'collections-drop'
    folder = ROOT/'research/work-items'/f'RE-002-node115-hashbrown-{family}-link'
    doc = json.loads((folder/'linked-comparison.json').read_bytes())
    require(doc['target_sha256'] == R.SHA, 'witness target')
    record, = [r for r in doc['records'] if r['id'].endswith(f'-{addr:x}')]
    # The folds archive uses a different ordering from its linked file.
    archive = (folder/'compiler-code.bin').read_bytes()
    offset = 81528 if addr == 0x5246570 else record['offset']
    body = archive[offset:][:record['length']]
    if addr == 0x5246570:
        require(body == archive[4140:4140+901], 'folds copies')
    target = im.body(addr)
    require(digest(body) == record['unlinked_sha256'] and digest(target) == record['target_body_sha256']
            and len(body) == len(target), 'unplaced witness')
    masks = []
    for f in record['fields']:
        off = f['offset']
        require(f['kind'] in (2, 4, 9) and f['addend'] == -4 and
                im.operand(addr, off) == f['destination'], 'witness destination')
        masks.append(dict(offset=off, width=4, kind=f['kind'], addend=-4))
    if len(body) == 139:
        field, = record['fields']
        require(field['destination'] == 0x51e83d0 and 'dying_next' in field['name'], 'iterator')
    result = compare(body, target, masks)
    require(result['relocation_qualified'], 'cleanup witness')
    return dict(id=record['id'], offset=offset, sha256=digest(body), raw=result['raw_equal_bytes'],
                fixed=result['non_relocation_bytes'], destinations=[f['destination'] for f in record['fields']])


def check(folder, im, relative, imports):
    funcs, name, parent_size = extract(folder)
    path, body, fields = funcs[name]
    masks = [f for f, _ in fields]
    target = im.body(START)
    require(len(body) == len(target) == END - START, 'complete extent')
    stats = compare(body, target, masks)
    require(stats['relocation_qualified'] and stats['non_relocation_bytes'] == 1254, 'fixed bytes')
    helpers, data, names = {}, {}, []
    data_file, = folder.glob('clone17.clone17.*-cgu.0.rcgu.o')
    with path.open('rb') as fh, data_file.open('rb') as dh:
        obj, data_obj = ELFFile(fh), ELFFile(dh)
        for (f, sym), (mask, ref), dest in zip(operands(obj, name), fields, EXPECTED, strict=True):
            off, kind = f['offset'], f['kind']
            require(f == mask and f['addend'] == -4 and body[off:off+4] == bytes(4), 'RELA')
            require(im.operand(START, off) == dest, 'destination')
            symbol = sym.name if kind == 2 else ref[1]
            names.append(symbol or obj.get_section(sym['st_shndx']).name)
            if kind == 2:
                owner = obj
                if sym['st_shndx'] == 'SHN_UNDEF':
                    owner = data_obj
                    sym, = owner.get_section_by_name('.symtab').get_symbol_by_name(symbol)
                if dest in relative:
                    suffix = b'/btree/map.rs' if dest >= 0x64a0000 else b'/btree/node.rs'
                    data[hex(dest)] = location(owner, sym, im, dest, relative, suffix)
                else:
                    msg = owner.get_section(sym['st_shndx']).data()
                    require(sym['st_value'] == 0 and msg.startswith(b'assertion failed: ')
                            and im.at(dest, len(msg)) == msg, 'assertion text')
                    data[hex(dest)] = msg.decode()
            elif symbol == '_Unwind_Resume':
                require(kind == 4 and im.at(dest, 2) == b'\xff\x25'
                        and imports[im.operand(dest, 2)] == symbol, 'PLT')
            elif symbol in ALLOC:
                require(kind == 9 and relative[dest] == ALLOC[symbol], 'allocator')
            else:
                require(kind in (4, 9), 'call')
                addr = dest if kind == 4 else relative[dest]
                _, code, rels = funcs[symbol]
                sizes = len(code), len(im.body(addr))
                info = dict(symbol=symbol, compiled=sizes[0], target=sizes[1])
                if addr in CLEANUP:
                    require(sizes == CLEANUP[addr], 'cleanup extent drift')
                    info['alternate'] = cleanup_witness(im, addr)
                else:
                    result = compare(code, im.body(addr), [m for m, _ in rels])
                    require(sizes[0] == sizes[1] and result['relocation_qualified'], symbol)
                    info.update(raw=result['raw_equal_bytes'], fixed=result['non_relocation_bytes'])
                helpers[hex(addr)] = info

    def valid(captured):
        return (len(captured) == len(body) and compare(body, captured, masks)['relocation_qualified']
                and all(struct.unpack_from('<i', captured, f['offset'])[0] + START + f['offset'] + 4 == dest
                        for f, dest in zip(masks, EXPECTED, strict=True)))

    require(valid(target) and not valid(target[:-1]) and not valid(target + bytes(1)), 'boundary')
    for pos in [0, len(body)-1] + [f['offset'] for f in masks]:
        bad = bytearray(target)
        bad[pos] ^= 1
        require(not valid(bad), 'mutation')
    return path, body, dict(start=START, end=END, source_offset=0, symbol=name, target_sha256=digest(target),
                            source_body_sha256=digest(body), object_sha256=digest(path.read_bytes()),
                            caller_bytes=parent_size, comparison=stats, relocations=masks,
                            symbols=names, destinations=EXPECTED, helpers=helpers, data=data)


def build_delta(records, bodies_sha, census_sha):
    row, = records
    proof, source = REL + '/census.json', REL + '/bodies.bin'
    require((row['start'], row['end'], row['source_body_sha256']) == (START, END, bodies_sha), 'entry')
    window = dict(id=WINDOW_PREFIX+format(START, 'x'), component='foundation', dependency='rust-alloc',
                  target='node115', start=START, end=END, target_body_sha256=row['target_sha256'],
                  label='BTreeMap::clone_subtree for LiquidateAction address to asset set (layout model)',
                  boundary_basis='Complete #115 FDE, STT_FUNC, equal CFI rows and LSDA',
                  source_kind='Rust 1.95.0 sysroot monomorphization',
                  source=dict(path=source, encoding='binary', offset=0, body_sha256=bodies_sha),
                  evidence=proof, relocations=dict(path=proof, pointer=['records', 0, 'relocations']))
    return dict(windows=[window], evidence_sha256={source: bodies_sha, proof: census_sha})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('folders', type=Path, nargs=3)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    require(len({p.resolve() for p in args.folders}) == 3, 'distinct builds')
    im = R.Image(R.NODE.read_bytes())
    require(digest(im.at(START, END-START)) == digest(im.body(START)), 'FDE')
    print('RE-005 #3912 Linux x86-64 node #115', R.SHA)
    require(im.ends[0x5b55710] == 0x5b55830 and im.at(0x5b55793, 1) == b'\xe8'
            and im.operand(0x5b55793, 1) == START, 'LiquidateAction clone call')
    first, second, control = args.folders
    rel, imports = dynamic()
    path, body, row = check(first, im, rel, imports)
    _, other, repeated = check(second, im, rel, imports)
    require(body == other and row == repeated, 'repeat')
    negative, = [b for p in control.glob('clone17.clone17.*.o') for n, b, _ in R.read_object(p)[0]
                 if 'clone_subtree' in n and len(b) > 1000]
    require(len(negative) == 1337, '8 units')
    row.update(control_sha256=digest(negative), control_bytes=len(negative))
    print('0x5b55710 call 0x5b55793', im.at(0x5b55793, 5).hex(), 'compiler parent', row['caller_bytes'])
    print(hex(START), hex(END), 'raw', row['comparison']['raw_equal_bytes'], 'fixed 1254/1254, 37 fields')
    print('Two equal builds. Rejected 1337 B control, both boundaries, two opcode and 37 operand flips')
    for addr, h in row['helpers'].items():
        print(addr, h['compiled'], h['target'], h.get('raw', 'extent mismatch'), h.get('fixed', '-'))
        if 'alternate' in h:
            print('alternate', h['alternate'])
    frame.unwind(im, path, row['symbol'], START)
    doc = dict(target_sha256=R.SHA, records=[row])
    for file, data in [('bodies.bin', body), ('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE/file).write_bytes(data)
        require((HERE/file).read_bytes() == data, file)
        print(file, digest(data))
    if args.register:
        register()


def register():
    require(HERE == ROOT/REL, 'packet path')
    records = json.loads((HERE/'census.json').read_bytes())['records']
    shard_path = ROOT/'research/byte-windows/dep-rust-alloc-02.json'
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
