"""RE-009 #3910. Place the account delete and DBCommon::write from sibling references."""
import argparse
import json
from pathlib import Path
import re
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
ITEMS = ROOT / 'research/work-items'
sys.path.insert(0, str(ITEMS / 'RE-009-i3910-archive-tx-placement'))
from check import SHA, addresses, frame, one, prior, require, sha, word
import visitor as elf

DELETE, WRITE, KEY = 0x3d4c310, 0x3d5eba0, 0x3d48020
WINDOW_PREFIX = 'node115-storage-account-batch-'
NAMES = {DELETE: 'Tables6delete17h', WRITE: 'DBWithThreadModeInner$GT$5write17h'}
PEERS = {DELETE: (0x3d4c6a0, 'RE-009-node115-db-table-delete/match.json'),
         WRITE: (0x2a0e680, 'RE-009-i3910-rocksdb-crate-census/census.json')}


def find(folder, start):
    for path in folder.glob('*.rcgu.o'):
        with path.open('rb') as stream:
            obj = ELFFile(stream)
            for s in obj.get_section_by_name('.symtab').iter_symbols():
                if s['st_info']['type'] != 'STT_FUNC' or NAMES[start] not in s.name:
                    continue
                sec = obj.get_section(s['st_shndx'])
                require(s['st_value'] == 0 and s['st_size'] == sec.data_size and
                        sec.name == '.text.'+s.name, 'STT_FUNC')
                yield s.name, obj.get_section_by_name('.eh_frame').data()


def stable(name):
    name = re.sub(r'17h[0-9a-f]{16}E$', '', name)
    return re.sub(r'^anon\.[0-9a-f]{32}\.(\d+)\.llvm\.\d+$', r'anon.\1', name)


def peers(start):
    base, path = PEERS[start]
    rec = one(r for r in json.loads((ITEMS/path).read_bytes())['records'] if r['start'] == base)
    body = elf.read(base, rec['end']-base)
    require(sha(body) == rec['target_body_sha256'], 'sibling')
    by_off = {r['offset']: r for r in rec.get('bindings', rec['relocations'])}
    for r in sorted(rec['relocations'], key=lambda x: x['offset']):
        off = r['offset']
        b = by_off[off]
        dest = base+off+4+word(body, off)
        require(dest == int(str(b['destination']), 0), 'sibling displacement')
        yield off, stable(b['symbol']), r.get('kind', r.get('type')), r['addend'], dest


def check_location(root, names, dynamic):
    # Symbols are defined in the dependency CGU. The path prefix varies by machine.
    for path in (root/'target/release/deps').glob('db_table_delete-*.rocksdb-*.rcgu.o'):
        with path.open('rb') as stream:
            if stream.read(4) != b'\x7fELF':
                continue
            stream.seek(0)
            obj = ELFFile(stream)
            syms = obj.get_section_by_name('.symtab')
            def section(name):
                s = one(x for x in syms.get_symbol_by_name(name)
                        if isinstance(x['st_shndx'], int))
                require(s['st_value'] == 0, 'data origin')
                return obj.get_section(s['st_shndx'])
            label, loc = names
            if not any(isinstance(s['st_shndx'], int) for s in syms.get_symbol_by_name(loc) or []):
                continue
            msg, record = section(label).data(), section(loc)
            ref = one(obj.get_section_by_name('.rela'+record.name).iter_relocations())
            require((ref['r_offset'], ref['r_info_type'], ref['r_addend']) == (0, 1, 0), 'ABS64')
            filename = section(syms.get_symbol(ref['r_info_sym']).name).data().rstrip(b'\0')
            require(filename.endswith(b'rocksdb-0.21.0/src/db_options.rs') and
                    record.data() == struct.pack('<QQII', 0, len(filename), 3195, 9), 'source Location')
            text, address = names.values()
            require(msg == b'Could not create RocksDB write options' == elf.read(text, len(msg)), 'panic')
            kind, addr = dynamic[address]
            require(kind == 'relative' and elf.read(address, 24) == struct.pack('<QQII', 0, 63, 3195, 9)
                    and elf.read(addr, 63).endswith(b'z_vendor/rocksdb/src/db_options.rs'), 'node Location')
            return dict(message=msg.decode(), target_file_va=addr, line=3195, column=9)
    raise ValueError('rocksdb data symbols')


def check_unwind(folder, name, eh, start, dynamic):
    _, _, src, lsda = elf.function(folder, name)
    pos = eh.index(src)
    obj_cie = frame(eh, pos+4-word(src, 4))
    a = one(r['fde'] for r in elf.rows if r['start'] == start)
    target = elf.read(a, len(src))
    c = a+4-word(target, 4)
    cie = elf.read(c, len(obj_cie))
    require(cie[9:14] == b'zPLR\0' and cie[18] == 0x9b and
            cie[:19]+bytes(4)+cie[23:] == obj_cie, 'CIE')
    slot = c+19+word(cie, 19)
    require(dynamic[slot] == ('relative', 0x5cad7b0), 'personality')
    return dict(cie_va=c, fde_va=a, personality_slot=slot, lsda_va=a+17+word(target, 17),
                cie=obj_cie.hex(), cfi=src[21:].hex(), lsda=lsda.hex())


def compare(root, start, windows, dynamic, plt):
    folder = root/('objects' if start == DELETE else 'write')
    name, eh = one(find(folder, start))
    size = 301 if start == DELETE else 365
    refs, target, body = elf.compare(folder, name, start, size)
    unwind = check_unwind(folder, name, eh, start, dynamic)
    placed = bytearray(body)
    bindings, constants = [], {}
    for (off, (sym, kind, add)), (peer, label, k, a, dest) in zip(
            sorted(refs.items()), peers(start), strict=True):
        require((kind, add) == (k, a) and add == -4, 'relocation')
        if start == DELETE and 'Table3key17h' in sym:
            require('3key' in label and dest == 0x3d47d20, 'slot key')
            dest = windows[KEY]['start']
            require('address-key' in windows[KEY]['id'], 'address key')
            elf.compare(folder, sym.removeprefix('.text.'), dest, 347)
        else:
            require(stable(sym) == label, 'different symbol '+sym)
        binding = dict(offset=off, symbol=stable(sym), kind=kind, addend=add,
                       sibling_offset=peer, destination=dest)
        if kind == 9:
            mode, child = dynamic[dest]
            if mode == 'relative':
                w = windows[child]
                require(sha(elf.read(child, w['end']-child)) == w['target_body_sha256'], 'GOT body')
                if sym.startswith('rocksdb_'):
                    require(sym in w['label'], 'C entry point')
                binding['child'] = child
            else:
                require((mode, child) == ('glob', sym), 'libc')
        elif kind == 2:
            constants[sym] = dest
        else:
            require(kind == 4 and body[off-1] == 0xe8, 'direct')
            if sym == '_Unwind_Resume':
                require(dest == plt, 'unwind PLT')
            elif 'DBCommon' in sym:
                require(dest == WRITE, 'write')
            else:
                require(dest in (KEY, 0x3d54580, 0x3d9e820) and dest in windows, 'direct helper')
        struct.pack_into('<i', placed, off, dest+add-start-off)
        bindings.append(binding)
    require(len(bindings) == (15 if start == DELETE else 18), 'field count')
    evidence = {}
    if start == WRITE:
        evidence = check_location(root, constants, dynamic)
    else:
        call = elf.read(0x3c27ce8, 5)
        require(call[0] == 0xe8 and 0x3c27ced+word(call, 1) == start, 'account caller')
        evidence['caller'] = call.hex()
    require(placed == target and placed != elf.read(start-1, size), 'placed bytes')
    for i in range(size):
        bad = placed.copy()
        bad[i] ^= 1
        require(bad != target, 'corruption')
    print(hex(start), 'placed', size, 'fields', len(bindings), 'all byte flips rejected')
    return dict(start=start, end=start+size, sibling=PEERS[start][0],
                object_hex=body.hex(), object_sha256=sha(body), placed_sha256=sha(placed),
                raw_equal_bytes=sum(x == y for x, y in zip(body, target)),
                bindings=bindings, unwind=unwind, evidence=evidence), bytes(placed)


def controls(root):
    out = {}
    for mode, start in [('direct', DELETE), ('nested', DELETE), ('objects', WRITE)]:
        folder = root/mode
        name, _ = one(find(folder, start))
        body, fields, _, _ = elf.function(folder, name)
        masked = {i+j for i in fields for j in range(4)}
        native = elf.read(start, 301 if start == DELETE else 365)
        require(len(body) == {'direct': 282, 'nested': 301, 'objects': 370}[mode], mode)
        diff = [] if len(native) != len(body) else [
            i for i, x in enumerate(native) if i not in masked and body[i] != x]
        require(len(native) != len(body) or diff, 'negative variant')
        print(mode, hex(start), 'size', len(body), 'vs', len(native), 'aligned differences', diff)
        out[mode] = dict(start=start, size=len(body), sha256=sha(body), aligned_differences=diff)
    return out


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    b, c = path+'/bodies.bin', path+'/census.json'
    rows = []
    for r in records:
        start = r['start']
        row = dict(id=WINDOW_PREFIX+format(start, 'x'), target='node115', component='storage',
                   start=start, end=r['end'], evidence=c, target_body_sha256=r['placed_sha256'],
                   label='Account table delete' if start == DELETE else 'rocksdb 0.21.0 DBCommon::write',
                   source_kind='first-party clean-room rebuild' if start == DELETE else 'published-crate rebuild',
                   boundary_basis='Complete #115 FDE, rustc 1.95.0 STT_FUNC, CFI and LSDA, placed RELA fields',
                   source=dict(path=b, encoding='binary', offset=r['source_offset'],
                               length=r['end']-start, body_sha256=r['placed_sha256']))
        if start == WRITE:
            row['dependency'] = 'vendored-crates'
        rows.append(row)
    return dict(windows=rows, evidence_sha256={b: bodies_sha, c: census_sha})


def register_storage():
    from register_census_delta import register
    index = ROOT/'research/byte-windows.json'
    shard = ROOT/'research/byte-windows/fp-storage.json'
    require(str(shard.relative_to(ROOT)) in json.loads(index.read_bytes())['shards'], 'shard')
    register(HERE)
    doc = json.loads(index.read_bytes())
    rows = [w for w in doc['windows'] if w['id'].startswith(WINDOW_PREFIX)]
    require(len(rows) == 2, 'delta')
    storage = json.loads(shard.read_bytes())
    for row in rows:
        doc['windows'].remove(row)
        storage['windows'].append(row)
    shard.write_text(json.dumps(storage, separators=(',', ':'), sort_keys=True)+'\n')
    index.write_text(json.dumps(doc, separators=(',', ':'), ensure_ascii=False, sort_keys=True)+'\n')


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('build', type=Path)
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--register', action='store_true')
    args = ap.parse_args()
    print('RE-009 #3910 Linux x86-64 node #115', SHA)
    registry = [w for w in prior.load_registry(ROOT)['windows'] if w['target'] == 'node115']
    windows = {w['start']: w for w in registry}
    dynamic, plt = addresses(elf.data, elf.secs)
    doc = dict(target_sha256=SHA, controls=controls(args.build), records=[])
    blob = b''
    for start in [DELETE, WRITE]:
        record, placed = compare(args.build, start, windows, dynamic, plt)
        for w in registry:
            if start < w['end'] and w['start'] < record['end']:
                require(w['id'] == WINDOW_PREFIX+format(start, 'x'), 'overlap '+w['id'])
        record['source_offset'] = len(blob)
        doc['records'].append(record)
        blob += placed
    for name, data in [('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()), ('bodies.bin', blob)]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, name)
    print('PASS', sha(blob), 'key helper already registered, no additional credit')
    if args.register:
        register_storage()
