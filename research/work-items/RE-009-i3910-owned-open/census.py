"""RE-009 #3910. Verify the owned RocksDB open and follow its actual ELF references."""
import argparse
from collections import Counter
import json
from pathlib import Path
import runpy
import struct
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
WORK = ROOT/'research/work-items'
home = runpy.run_path(str(WORK/'RE-009-i3910-home-scan/census.py'))
definition = home['definition']
from check import SHA, addresses, one, require, sha, word
from visitor import compare, data, function, read, rows, secs

START = 0x57c6530
WINDOW_PREFIX = 'node115-fp-storage-owned-open-57c6530'
NATIVE = {
    'rocksdb_block_based_options_create': 0x5d34b20,
    'rocksdb_cache_create_lru': 0x5d35250,
    'rocksdb_block_based_options_set_block_cache': 0x5d35ae0,
    'rocksdb_block_based_options_set_block_size': 0x5d34c40,
    'rocksdb_options_create': 0x5d35660,
    'rocksdb_options_set_create_if_missing': 0x5d34c50,
    'rocksdb_options_set_write_buffer_size': 0x5d34c60,
    'rocksdb_options_set_block_based_table_factory': 0x5d356e0,
    'rocksdb_options_destroy': 0x5d35930,
    'rocksdb_block_based_options_destroy': 0x5d35410,
    'rocksdb_close': 0x5d35a10,
    'rocksdb_cache_destroy': 0x5d35150,
}
FDE = {r['start']: r['fde'] for r in rows}


def children(objects, path, calls):
    # Two CGUs can have local symbols with identical names. Prefer the one
    # in the referring object. Follow aliases via the defining section.
    defs = {}
    for obj, name, n in definition(objects, ''):
        if name not in defs or obj == path:
            defs[name] = (obj, n)
    gaps = {0x5a007c0: (3650, 825), 0x57e1970: (170, 206), 0x51df460: (922, 938)}
    checked = []
    for addr, label in sorted(calls.items()):
        name = label.removeprefix('.text.')
        obj, size = defs[name]
        extent = word(read(FDE[addr]+12, 4), 0)
        print('callee', hex(addr), size, extent)
        if size != extent:
            require(gaps.pop(addr) == (size, extent), 'unexpected child sizes')
            continue
        with obj.open('rb') as stream:
            elf = ELFFile(stream)
            sym = one(elf.get_section_by_name('.symtab').get_symbol_by_name(name))
            sec = elf.get_section(sym['st_shndx'])
            require(sec.name.startswith('.text.') and sec['sh_size'] == size, 'child section')
            actual = sec.name[6:]
        with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
            (Path(tmp)/obj.name).symlink_to(obj.resolve())
            edges, _, _ = compare(tmp, actual, addr, extent)
            if addr == 0x5828940:
                i = one(i for i, (s, k, a) in edges.items() if (s, k, a) == ('rocksdb_open', 9, -4))
                require(addr+i+4+word(read(addr+i, 4), 0) == 0x64e6f90, 'native open slot')
        checked.append(addr)
    require(not gaps and len(checked) == 9, 'callee counts')
    print('matched children', ' '.join(map(hex, checked)))


def check_data(dyn, fields):
    for i, suffix, line, col in [
        (0x627, b'rocksdb/src/db_options.rs', 650, 9),
        (0x65a, b'rocksdb/src/db_options.rs', 3065, 13),
        (0x696, b'rocksdb/src/db_options.rs', 56, 86),
        (0x6af, b'db/src/owned_db_home.rs', 72, 37),
        (0x902, b'db/src/rocks_db.rs', 58, 49),
    ]:
        addr = fields[i]
        n, l, c = struct.unpack('<QII', read(addr+8, 16))
        require(read(dyn[addr][1], n).endswith(suffix) and (l, c) == (line, col), 'Location')
        print(hex(addr), suffix.decode(), line, col)
    for i, literal in [
        (0x3ad, b'#Failed to convert path to CString: \xc0\0'),
        (0x620, b'Could not create RocksDB block based options'),
        (0x653, b'Could not create RocksDB options'),
        (0x6a8, b'no entry found for key'),
        (0x70f, b'%Failed to create RocksDB directory: `\xc0\x02`.\0'),
        (0x7c1, b'Could not initialize database.'),
        (0x8f4, b'called `Result::unwrap()` on an `Err` value'),
    ]:
        require(read(fields[i], len(literal)) == literal, 'diagnostic')
    v = fields[0x8fb]
    require(v == 0x64b0c50 and read(v, 32) == struct.pack('<4Q', 0, 24, 8, 0)
            and dyn[v] == ('relative', 0x57e1950) and dyn[v+24] == ('relative', 0x57e9100),
            'error vtable')
    require(fields[0x7b6] == fields[0x7c1], 'overlapping loads')


def check(tree):
    objects = tree/'objects/2'
    part = '9OwnedHome4open17h'
    path, name, size = one(definition(objects, part))
    _, alt, other = one(definition(tree/'objects/3', part))
    _, outlined, _, _ = function(tree/'objects/3', alt)
    require(other == 1147 and any('7open_cf' in r[0] for r in outlined.values()), '3 CGU control')
    print('3 CGUs', other, 'open_cf outlined')
    require(size == 2948, 'Rust extent')
    refs, target, body = compare(objects, name, START, size)
    _, _, fde, lsda = function(objects, name)
    dyn, stub = addresses(data, secs)
    pos = FDE[START]
    check_cie = runpy.run_path(str(WORK/'RE-009-i3910-archive-cleanup/census.py'))['check_cie']
    cie = check_cie(path, name, pos, dyn)
    require(pos == 0x1376ac8 and len(lsda) == 228 and pos+17+word(read(pos+17, 4), 0) == 0x3cd9d8,
            'unwind')
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    caller = 0x543e5b0
    require(word(read(FDE[caller]+12, 4), 0) == 451 and
            list(md.disasm_lite(read(caller, 0x543e643-caller), caller))[-1] ==
            (0x543e63e, 5, 'call', hex(START)), 'xref')
    ins = list(md.disasm(target, START))
    require(len(ins) == 603 and sum(i.size for i in ins) == size, 'decode')
    operands = {i.address-START+i.disp_offset for i in ins if i.disp_size == 4 and '[rip ' in i.op_str}
    calls = {i.address-START+1 for i in ins if i.bytes[0] == 0xe8}
    require(Counter(k for _, k, _ in refs.values()) == {2: 14, 4: 19, 9: 57}
            and operands == {i for i, r in refs.items() if r[1] != 4}
            and calls == {i for i, r in refs.items() if r[1] == 4}, 'relocation coverage')
    fields, bindings, direct, native, relocs = {}, {}, {}, {}, []
    for i, (sym, kind, add) in sorted(refs.items()):
        require(add == (10 if i == 0x7b6 else -4), 'RELA addend')
        dest = START+i+word(target, i)-add
        require(bindings.setdefault(sym, dest) == dest, 'inconsistent binding')
        fields[i] = dest
        row = dict(offset=i, width=4, type=kind, addend=add, symbol=sym, target_va=hex(dest))
        if kind == 4:
            if sym == '_Unwind_Resume':
                require(dest == stub, 'resume PLT')
            else:
                require(direct.setdefault(dest, sym) == sym, 'direct target')
        if kind == 9:
            mode, indirect = dyn[dest]
            require(mode == 'relative' or (mode, indirect, sym) == ('glob', 'memcpy', 'memcpy'), 'GOT')
            row['got'] = [mode, hex(indirect) if mode == 'relative' else indirect]
            if sym.startswith('rocksdb_'):
                native[sym] = indirect
        relocs.append(row)
    require(native == NATIVE and dyn[0x64e6f90] == ('relative', 0x5d33cb0), 'native bindings')
    require(fields[0x30c] == 0x5b9ae60 and fields[0x485] == 0x5828940 and
            fields[0xaeb] == 0x57e55a0, 'shared open callees')
    print('caller 0x543e63e, 12 native destinations, open_raw -> 0x64e6f90 -> 0x5d33cb0')
    check_data(dyn, fields)
    children(objects, path, direct)
    diff = [i for i, (b, t) in enumerate(zip(body, target)) if b != t]
    mask = {i+j for i in refs for j in range(4)}
    require(len(diff) == 281 and set(diff) <= mask, 'coverage')

    def agrees(buf):
        return (len(buf) == size and all(buf[i] == b for i, b in enumerate(body) if i not in mask)
                and all(START+i+word(buf, i)-refs[i][2] == d for i, d in fields.items()))

    require(agrees(target) and not agrees(target[:-1]), 'extent')
    bad = bytearray(target)
    for i in range(size):
        bad[i] ^= 1
        require(not agrees(bad), 'mutation')
        bad[i] ^= 1
    print('PASS 2948 one-bit changes, shift, truncation, LSDA shift')
    return body, dict(start=START, end=START+size, target_sha256=sha(target), source_offset=0,
                      source_body_sha256=sha(body), symbol=name, caller='0x543e63e', fde=hex(pos),
                      compiler_fde=fde.hex(), cie=cie, compiler_lsda=lsda.hex(), lsda_va='0x3cd9d8',
                      differences=diff, unmasked=size-len(mask), raw_equal=size-len(diff), relocations=relocs)


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(ROOT).as_posix()
    b, c = prefix+'/bodies.bin', prefix+'/census.json'
    windows = []
    for k, r in enumerate(records):
        start = r['start']
        label = 'Owned DbHome core RocksDB open'
        windows.append(dict(
            id=WINDOW_PREFIX, component='storage', target='node115',
            start=start, end=r['end'], label=label, target_body_sha256=r['target_sha256'],
            evidence=c, source_kind='first-party clean-room rebuild',
            boundary_basis='ELF FDE, Rust STT_FUNC, E8 xrefs, CFI and LSDA',
            source=dict(path=b, encoding='binary', offset=r['source_offset'],
                        length=r['end']-start, body_sha256=r['source_body_sha256']),
            relocations=dict(path=c, pointer=['records', k, 'relocations'])))
    return dict(windows=windows, evidence_sha256={b: bodies_sha, c: census_sha})


def register_storage():
    from register_census_delta import register
    index = ROOT/"research/byte-windows.json"
    shard = ROOT/"research/byte-windows/fp-storage.json"
    old = index.read_bytes()
    require(shard.relative_to(ROOT).as_posix() in json.loads(old)["shards"], "storage shard")
    register(HERE)
    doc, storage = json.loads(index.read_bytes()), json.loads(shard.read_bytes())
    new = [w for w in doc["windows"] if w["id"].startswith(WINDOW_PREFIX)]
    require(len(new) == 1, "registered rows")
    storage["windows"].extend(new)
    doc["windows"] = [w for w in doc["windows"] if w not in new]
    shard.write_text(json.dumps(storage, separators=(",", ":"))+"\n", encoding="utf-8")
    fmt = dict(indent=2) if old.startswith(b"{\n") else dict(separators=(",", ":"))
    index.write_text(json.dumps(doc, ensure_ascii=False, **fmt)+"\n", encoding="utf-8")


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('tree', choices=('a', 'b'))
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    print('RE-009 #3910 Linux x86-64 node #115', SHA)
    blob, result = check(ROOT/f'work/core13-{args.tree}')
    report = dict(target_sha256=SHA, records=[result])
    for name, content in [('bodies.bin', blob), ('census.json', (json.dumps(report, indent=2)+'\n').encode())]:
        if args.write:
            (HERE/name).write_bytes(content)
        require((HERE/name).read_bytes() == content, name)
    if args.register:
        register_storage()
