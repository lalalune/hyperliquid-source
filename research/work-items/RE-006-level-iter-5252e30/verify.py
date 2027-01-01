"""RE-006 #3915. Upper paired level drops and the iterator shared by two removal paths."""
import argparse
import io
import os
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
ITEMS = ROOT / 'research/work-items'
REL = 'research/work-items/RE-006-level-iter-5252e30'
PREFIX = 'node115-re006-level-iter-'
sys.path.insert(0, str(ITEMS / 'RE-001-node115-paired-level-maps'))
import census as probe
sys.path.insert(0, str(ITEMS / 'RE-006-level-option-2ddd410'))
import verify as option

l, v, check, sha = option.level, option.v, option.check, option.sha
PAIRS = [(0x4852d60, 0x487ee80, 0x487eb30, 0x49c4280),
         (0x4857540, 0x4851420, 0x48510d0, 0x4ad3210)]
ITER, NEXT, DEQUE = 0x5252e30, 0x51e5b40, 0x5859230
LOCS = {(600, 48): 0x64a36e8, (198, 39): 0x64a37a8}
GOT = {'_rjem_sdallocx': (0x64df4a0, 0x635de30), '16panic_in_cleanup': (0x64df4c0, 0x1680cab),
       '13unwrap_failed': (0x64df830, 0x1680c10)}


INDEX = ITEMS/'RE-001-node115-fam-a-type-drop-glue/harness'
BOOK_FLAGS = ['rustc', '+1.95.0', '--edition=2024', '-O', '-Coverflow-checks=yes', '-Clto=thin',
              '-Clinker=true', '-Csave-temps', '-Ccodegen-units=16']
BOOK_PATH = '/home/ubuntu/hl/code_Mainnet/z_vendor'
BOOK_CARGO = 'cargo +1.95.0 build -j3 --release --offline --locked -p indexmap'
BOOK_ROUTES = {0x487eb30: (0x524c780, 0x585f000, 0x4858710),
               0x48510d0: (0x52472e0, 0x585f7a0, 0x4858780)}
GOT['24panic_const_add_overflow'] = (0x64df520, 0x1681da0)
LOCS.update({(2489, 9): 0x649e8b8, (169, 43): 0x649ea60})


def book_object(obj, idx, sec, locations):
    st = obj.get_section_by_name('.symtab')
    refs = obj.get_section_by_name('.rela.eh_frame')
    frames = obj.get_section(refs['sh_info']).data()
    pcs = {st.get_symbol(r['r_info_sym'])['st_shndx']: r['r_offset'] for r in refs.iter_relocations()
           if (r['r_info_type'], r['r_addend']) == (2, 0)}
    pc = pcs[idx]
    c = pc-4-l.word(frames, pc-4)
    exc = obj.get_section_index('.gcc_except_table.'+sec.name[6:])
    check(pcs[exc] == pc+9 and l.word(frames, pc+4) == len(sec.data()), 'book unwind')
    fields = []
    for r in obj.get_section_by_name('.rela'+sec.name).iter_relocations():
        s = st.get_symbol(r['r_info_sym'])
        name = s.name or obj.get_section(s['st_shndx']).name
        item = dict(offset=r['r_offset'], kind=r['r_info_type'], addend=r['r_addend'], symbol=name)
        if item['kind'] == 2:
            item.update(locations[name])
        fields.append(item)
    return dict(symbol=sec.name, fields=fields, body=sec.data().hex(), cie=l.record(frames, c).hex(),
                frame=l.record(frames, pc-8).hex(), lsda=obj.get_section(exc).data().hex())


def book_build(folder, threshold):
    vendor = ROOT/'src/node115-risk-spot-hold-reserve/vendor'
    remap = f'--remap-path-prefix={vendor}={BOOK_PATH}'
    index = folder/'maps'
    subprocess.run(BOOK_CARGO.split()+['--target-dir', index], cwd=INDEX, check=True,
                   env=dict(os.environ, RUSTFLAGS=remap))
    cmd = BOOK_FLAGS+[remap, '-Cllvm-args=-inline-threshold='+str(threshold)]
    for path, name in [(index, 'indexmap'), (folder, 'tikv_jemallocator')]:
        deps = path/'release/deps'
        lib, = deps.glob('lib'+name+'-*.rlib')
        cmd += ['-L', 'dependency='+str(deps), '--extern', name+'='+str(lib)]
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        subprocess.run(cmd+[str(HERE/'probe.rs')], cwd=tmp, check=True)
        locations, roots = {}, []
        for path in Path(tmp).glob('probe.*rcgu.o'):
            obj = v.ELFFile(io.BytesIO(path.read_bytes()))
            st = obj.get_section_by_name('.symtab')
            for s in st.iter_symbols():
                idx = s['st_shndx']
                if not isinstance(idx, int):
                    continue
                if 'drop_in_place$LT$probe..Book$GT$' in s.name and s['st_info']['type'] == 'STT_FUNC':
                    sec = obj.get_section(idx)
                    check(s['st_value'] == 0 and s['st_size'] == len(sec.data()), 'book function')
                    roots.append((obj, idx, sec))
                if not s.name.startswith('anon.') or s['st_size'] != 24:
                    continue
                sec = obj.get_section(idx)
                data = sec.data()
                if len(data) != 24 or struct.unpack_from('<II', data, 16) not in [(2489, 9), (169, 43)]:
                    continue
                rel, = obj.get_section_by_name('.rela'+sec.name).iter_relocations()
                check((s['st_value'], rel['r_offset'], rel['r_info_type'], rel['r_addend']) == (0, 0, 1, 0),
                      'file pointer')
                string = st.get_symbol(rel['r_info_sym'])
                raw = obj.get_section(string['st_shndx']).data()[string['st_value']:][:l.word(data, 8)]
                locations[s.name] = dict(path=raw.decode(), data=data.hex())
        root, = roots
        if threshold == 225:
            return dict(size=len(root[2].data()), sha256=sha(root[2].data()))
        return book_object(*root, locations)


def bind_book(obj, parent, pair):
    tree, ring, users = BOOK_ROUTES[parent]
    targets = {
        0x16: ('probe..Map', pair), 0x101: ('indexmap..Bucket', 0x5b21620),
        0x1f2: ('BTreeMap', tree), 0x1fe: ('VecDeque', ring), 0x28c: ('_Unwind_Resume', v.resume),
        0x298: ('IndexMap$LT$u64', 0x4858e40), 0x2a6: ('Vec$LT$indexmap..Bucket', 0x4856290),
        0x2d7: ('IndexMap$LT$$u5b$u8', 0x4850800), 0x2f1: ('indexmap..Bucket', 0x5b21620),
        0x31d: ('probe..Slab', 0x4850c30), 0x32c: ('probe..Map', users), 0x335: ('_Unwind_Resume', v.resume)}
    links = {}
    equal_sites = {f['offset'] for f in obj['fields'] if f['kind'] == 4}
    check(equal_sites == set(targets), 'PLT32 sites')
    for f in obj['fields']:
        if f['kind'] == 4:
            role, address = targets[f['offset']]
            name = f['symbol'].removeprefix('.text.')
            check(role in name and links.setdefault(name, address) == address, 'book callee')
            if address != v.resume:
                v.fde(address)
    return links


def build():
    folder = ROOT / 'work/level-iter-5252e30'
    subprocess.run(probe.CARGO.split()+['--target-dir', folder], cwd=probe.HARNESS, check=True)
    result = {}
    for flags in [probe.BUILD, probe.ITER_BUILD]:
        with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
            pool = probe.build(tmp, folder/'release/deps', flags, 'probe.rs')
            for name, data in sorted(pool.items()):
                elf = v.ELFFile(io.BytesIO(data))
                sym, = elf.get_section_by_name('.symtab').get_symbol_by_name(name)
                idx = sym['st_shndx']
                sec = elf.get_section(idx)
                n = len(sec.data())
                if n not in (208, 417, 1030, 938, 1257, 297):
                    continue
                check(sym['st_value'] == 0 and sym['st_size'] == n and sec.name == '.text.'+name, 'symbol')
                if n in (1257, 297):
                    result[str(n)] = dict(symbol=name, size=n, sha256=sha(sec.data()))
                else:
                    result[name] = option.extract(elf, idx, sec)
    result['book'] = book_build(folder, 300)
    result['control'] = book_build(folder, 225)
    return result


def unwind(a, obj):
    # Compare every non-padding byte, including both placed address references.
    p = v.index[a]
    target = v.data('.eh_frame', p, l.word(v.data('.eh_frame', p, 4), 0)+4)
    c = p+4-l.word(target, 4)
    table = v.fde(a)[1]
    cie, frame, lsda = [bytearray.fromhex(obj[k]) for k in ('cie', 'frame', 'lsda')]
    tc = v.data('.eh_frame', c, len(cie))
    slot = c+19+struct.unpack_from('<i', tc, 19)[0]
    check(l.relative[slot] == 0x5cad7b0, 'personality')
    struct.pack_into('<i', cie, 19, slot-c-19)
    check(cie == tc, 'CIE')
    struct.pack_into('<Ii', frame, 4, p+4-c, a-p-8)
    struct.pack_into('<i', frame, 17, table-p-17)
    delta = len(frame)-len(target)
    check(delta == (4 if a in (0x4852d60, 0x4857540, NEXT) else 0)
          and frame[4:] == target[4:] + bytes(delta), 'CFI')
    check(lsda == v.data('.gcc_except_table', table, len(lsda)), 'LSDA')
    print(f'FDE {p:#x} padding delta {delta} CIE {c:#x} LSDA {table:#x} {lsda.hex()}')


def place(a, obj, direct):
    b = bytearray.fromhex(obj['body'])
    links = []
    for f in obj['fields']:
        i, k, name = f['offset'], f['kind'], f['symbol'].removeprefix('.text.')
        check(b[i:i+4] == bytes(4) and f['addend'] == -4, 'addend')
        if k == 4:
            check(b[i-1] in (0xe8, 0xe9), 'PLT32')
            dest = direct[name]
        elif k == 9:
            dest, want = next(value for suffix, value in GOT.items() if name.endswith(suffix))
            check(l.relative[dest] == want and v.data('.got', dest, 8) == bytes(8), 'GOT')
        else:
            check(k == 2 and b[i-3:i-1] == b'\x48\x8d', 'PC32')
            path, data = f['path'].encode(), bytes.fromhex(f['data'])
            dest = LOCS[struct.unpack_from('<II', data, 16)]
            expected = (BOOK_PATH+'/hashbrown-0.15.2/src/raw/mod.rs').encode()
            check((path == expected if a in BOOK_ROUTES else path.endswith(b'/alloc/src/collections/btree/navigate.rs')) and
                  v.data('.rodata', l.relative[dest], len(path)) == path and
                  v.data('.data.rel.ro', dest, 24) == data, 'Location')
        struct.pack_into('<i', b, i, dest-4-a-i)
        links.append((i, k, dest))
    return bytes(b), links


def verify(pool):
    v.image = (ROOT/l.TARGET).read_bytes()
    check(sha(v.image) == v.SHA == probe.DIGEST, 'node #115 digest')
    print('RE-006 #3915', v.SHA, 'capstone', v.cs.__version__, 'pyelftools', v.elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    v.index = v.unwind_index()
    v.slots, v.resume = v.bindings()
    l.relative = {a: d for a, i, d in struct.iter_unpack('<QQq', v.section('.rela.dyn').data()) if i == 8}
    check(v.resume == 0x63f0a50 and v.fde(DEQUE)[0] == pool['297']['size'], 'external edges')
    check(pool['1257']['size'] != v.fde(ITER)[0] == 1030, 'paired build gap')
    print('paired build iterator', pool['1257']['size'], 'target', v.fde(ITER)[0])
    for addr in [0x4dde9a0, 0x4dded40]:
        ins = l.code(addr)
        v.expect(ins, 0x2dc, 'mov rdi, rsp')
        v.expect(ins, 0x2df, f'call {ITER:#x}')
        print(f'{addr:#x}+0x2df -> {ITER:#x}')
    root, = [n for n in pool if 'probe..State' in n]
    cleanup, = [n for n in pool if 'probe..l1_map..L1Map' in n]
    it, = [n for n in pool if 'drop_in_place' in n and 'IntoIter' in n]
    advance = pool[it]['fields'][0]['symbol'].removeprefix('.text.')
    wrong, = [n for n in pool if 'dying_next' in n and n != advance]
    check('dying_next' in advance and len(pool[wrong]['body']) == 938*2, 'iterator symbol')
    dests = {pool['297']['symbol']: DEQUE, pool['1257']['symbol']: ITER,
             '_Unwind_Resume': v.resume, advance: NEXT}
    check(pool['control']['size'] == 406, 'book extent control')
    print('book control', pool['control']['size'])
    windows, records, blob = [], [], bytearray()

    def test(a, name, count, label=None):
        obj = pool[name]
        b, links = place(a, obj, dests)
        check(len(links) == count, 'field count')
        target = l.compare(a, b, [])
        diff = [i for i, (u, w) in enumerate(zip(bytes.fromhex(obj['body']), target)) if u != w]
        print(f'{a:#x}..{a+len(b):#x}', sha(b), 'placed differences [] raw differences', diff)
        print('offset/type/destination', [(hex(i), k, hex(d)) for i, k, d in links])
        unwind(a, obj)
        for i in [0] + [x[0] for x in links]:
            bad = bytearray(b)
            bad[i] ^= 1
            v.reject('text', lambda: l.compare(a, bad, []))
        v.reject('extent', lambda: l.compare(a, b[:-1], []))
        v.reject('LSDA', lambda: unwind(a, dict(obj, lsda='00'+obj['lsda'][2:])))
        f = bytearray.fromhex(obj['frame'])
        f[21] ^= 1
        v.reject('CFI', lambda: unwind(a, dict(obj, frame=f.hex())))
        records.append(dict(start=a, symbol=name, bindings=links, differences=diff))
        if label:
            windows.append(dict(id=PREFIX+f'{a:x}', component='orderbook', dependency='rust-core',
                target='node115', start=a, end=a+len(b), label=label+f' ({a:#x})',
                target_body_sha256=sha(b), source_kind='sysroot-crate rebuild',
                boundary_basis='Complete #115 FDE, rustc 1.95.0 drop_in_place, book callers and LSDA',
                source=dict(path=REL+'/bodies.bin', encoding='binary', offset=len(blob), body_sha256=sha(b)),
                evidence=REL+'/windows.json', relocations=None))
            blob.extend(b)

    for a, drop, parent, decoder in PAIRS:
        ins = l.code(parent)
        v.expect(ins, 14, 'add rdi, 0xa8')
        v.expect(ins, 21, f'call {a:#x}')
        v.expect(l.code(decoder), 0xe35, f'call {a:#x}')
        print(f'{parent:#x}+0x15 (field +0xa8), {decoder:#x}+0xe35 -> {a:#x}')
        dec = l.code(decoder)
        for off in (0x21bb, 0x2dcd, 0x2fd5, 0x2fff):
            v.expect(dec, off, f'call {parent:#x}')
        dests.update(bind_book(pool['book'], parent, a))
        test(parent, 'book', 31, 'core drop_in_place for book with two level maps and two IndexMaps')
        dests[cleanup] = drop
        test(a, root, 10, 'core drop_in_place for adjacent level maps')
        test(drop, cleanup, 5)
        other, = [d for _, d, _, _ in PAIRS if d != drop]
        bad, _ = place(a, pool[root], dict(dests, **{cleanup: other}))
        v.reject('text', lambda: l.compare(a, bad, []))
    test(ITER, it, 6, 'core drop_in_place for level BTreeMap IntoIter')
    test(NEXT, advance, 8)
    bad, _ = place(NEXT, pool[wrong], dests)
    v.reject('text', lambda: l.compare(NEXT, bad, []))
    print('5 rust-core windows', len(blob), 'bytes, 3 helpers confirmed only')
    inputs = [INDEX/'Cargo.lock', probe.HERE/'probe.rs', probe.HERE/'census.py', probe.HARNESS/'Cargo.lock',
              ROOT/'src/node115-base/src/l1_map.rs']
    result = dict(target=dict(path=l.TARGET, sha256=v.SHA), compiled=pool, records=records, windows=windows,
                  inputs={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in inputs},
                  book_source=sha((HERE/'probe.rs').read_bytes()), commands=[probe.CARGO, probe.BUILD, probe.ITER_BUILD, BOOK_CARGO, BOOK_FLAGS])
    return {'windows.json': (json.dumps(result, indent=2, sort_keys=True)+'\n').encode(), 'bodies.bin': blob}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    parser.add_argument('--rebuild', action='store_true')
    args = parser.parse_args()
    if args.write or args.rebuild:
        pool = build()
        check(pool == build(), 'two builds')
    else:
        pool = json.loads((HERE/'windows.json').read_bytes())['compiled']
    with (ROOT/l.TARGET).open('rb') as stream:
        v.elf = v.ELFFile(stream)
        for name, data in verify(pool).items():
            if args.write:
                (HERE/name).write_bytes(data)
            check((HERE/name).read_bytes() == data, name)
    if args.register:
        option.REL, option.PREFIX = REL, PREFIX
        option.register()
