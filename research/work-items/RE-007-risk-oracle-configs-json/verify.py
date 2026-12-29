"""RE-007 #3916. Static ReferenceOracleConfigs JSON reader comparison for #115."""
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
WORK = Path('research/work-items')
BASE = (WORK/'RE-002-node115-elf-json-struct-readers').resolve()
seq = runpy.run_path(str(WORK/'RE-007-risk-clearinghouse-seq-read/verify.py'))
tier, require, sha, compare, decode, NODE = (seq[k] for k in
    ('tier', 'require', 'sha', 'compare', 'decode', 'NODE'))
VA, SIZE = 0x1f39a30, 3675
CMD = 'cargo +1.95.0 rustc --bin json_struct_readers --offline --locked --release --quiet -- -Csave-temps -Clinker=true'
FLAGS = '-Csymbol-mangling-version=v0'
# (operand sites, destination or GOT slot, symbol fragment)
DIRECT = [
    ((135, 1121, 2784, 2860, 2933, 3303, 3349), 0x1d75420, '10peek_error'),
    ((254,), 0x1db9350, '12has_next_key'),
    ((636,), 0x1d75560, '12ignore_value'),
    ((799, 1156), 0x1e79950, '21ReferenceOracleConfig'),
    ((937, 1737), 0x2d64280, '8SmallMap'),
    ((1056, 1338), 0x1dbe700, '16has_next_element'),
    ((1233,), 0x1d77cf0, '7end_seq'),
    ((1706, 3134, 3237), 0x2e31fb0, '6custom'),
    ((1847, 2615, 2727), 0x24500a0, '10dying_next'),
    ((1892,), 0x1d77b70, '7end_map'),
    ((2332, 2350), 0x1daeb80, '9ErrorCode'),
    ((2443,), 0x2cf8390, '12fix_position'),
    ((2492,), 0x2cf1300, '14invalid_length'),
    ((3017,), 0x1d76fd0, '17peek_invalid_type'),
    ((3518, 3665), 0x63f0a50, '_Unwind_Resume'),
    ((3534, 3552, 3570, 3588), 0x1d9fd90, '22ReferenceOracleConfigs'),
    ((3657,), 0x1da5f10, '13drop_in_place'),
]
GOT = [
    ((346,), 0x64e08f8, '7StrReadNtB5_4Read9parse_str', 0x5c56b60),
    ((1512, 2419, 3510), 0x64df4a0, 'sdallocx', 0x635de30),
    ((3394, 3409, 3448, 3463), 0x64df520, '24panic_const_add_overflow', 0x1681da0),
    ((3422, 3435), 0x64df848, '24panic_const_sub_overflow', 0x1681e40),
    ((3596, 3671), 0x64df4c0, '16panic_in_cleanup', 0x1680cab),
]
DATA = [
    ((1644, 3165), 0x5d28bf, 'anon.'),
    ((1684, 3102, 3205), 0x24a7c50, '7Display3fmt'),
    ((1696,), 0x4325c4, 'anon.'),
    ((2478,), 0x6422508, 'anon.'),
    ((2485,), 0x6420058, 'anon.'),
    ((3001,), 0x6426310, 'anon.'),
    ((3062,), 0x5d5373, 'anon.'),
    ((3114, 3217), 0x43351a, 'anon.'),
    ((3384, 3403), 0x64229e8, 'anon.'),
    ((3416, 3457), 0x6424458, 'anon.'),
    ((3429, 3442), 0x6424440, 'anon.'),
]
EXPECTED = {off: (kind, addr, role) for kind, group in [(2, DATA), (4, DIRECT), (9, GOT)]
            for sites, addr, role, *_ in group for off in sites}


def symbol(elf, tab, r):
    dst = elf.get_section(tab['sh_link']).get_symbol(r['r_info_sym'])
    return dst, dst.name or elf.get_section(dst['st_shndx']).name


def build(out, control=False):
    shutil.copytree(BASE/'src', out/'src')
    shutil.copyfile(BASE/'Cargo.lock', out/'Cargo.lock')
    manifest = (BASE/'Cargo.toml').read_text(encoding="utf-8").replace('"../', '"' + str(BASE.parent) + '/')
    (out/'Cargo.toml').write_text(manifest, encoding="utf-8")
    if control:
        root = (HERE/'root.rs').read_text(encoding="utf-8").replace('std::hint::black_box(Iter::next as *const ());', '')
    else:
        root = (HERE/'root.rs').read_text(encoding="utf-8")
    shutil.copyfile(HERE/'lib.rs', out/'src/lib.rs')
    path = out/'src/main.rs'
    path.write_text(path.read_text(encoding="utf-8").replace('structs::all();', 'structs::all(); structs::extra();'), encoding="utf-8")
    path = out/'src/first.rs'
    path.write_text(path.read_text(encoding="utf-8") + root, encoding="utf-8")
    env = dict(os.environ, CARGO_HOME=str(out/'home'), CARGO_TARGET_DIR=str(out/'target'),
               CARGO_INCREMENTAL='0', CARGO_BUILD_JOBS='2', RUSTFLAGS=FLAGS)
    env.pop('CARGO_ENCODED_RUSTFLAGS', None)
    subprocess.run(CMD.split(), cwd=out, env=env, check=True)
    found, definitions, externals = [], {}, {}
    for obj in (out/'target/release/deps').glob('json_struct_readers-*.rcgu.o'):
        data = obj.read_bytes()
        if not data.startswith(b'\x7fELF'):
            continue
        elf = ELFFile(io.BytesIO(data))
        for sym in elf.get_section_by_name('.symtab').iter_symbols():
            if not isinstance(sym['st_shndx'], int):
                continue
            if sym.name.startswith('anon.'):
                externals[sym.name] = (elf.get_section(sym['st_shndx']), elf)
                definitions[sym.name] = elf.get_section(sym['st_shndx']).data()[sym['st_value']:]
            if sym['st_info']['type'] != 'STT_FUNC' or '22ReferenceOracleConfigs' not in sym.name:
                continue
            if '18deserialize_struct' in sym.name or ('13drop_in_place' in sym.name and '6Result' in sym.name):
                found.append((elf, obj, sym))
    result = {}
    for elf, obj, sym in found:
        addr = VA if '18deserialize_struct' in sym.name else DROP
        require(addr not in result, 'ambiguous symbol')
        result[addr] = extract(elf, obj, sym, definitions, externals, control, addr)
    require(set(result) == {DROP, VA}, 'both symbols')
    return result


def extract(elf, obj, sym, definitions, externals, control, addr):
    length = SIZE if addr == VA else LENGTH
    sec = elf.get_section(sym['st_shndx'])
    body = sec.data()
    require(sym['st_size'] == len(body) and sym['st_value'] == 0, 'object extent')
    if not control:
        require(len(body) == length, f'extent {addr:#x} {len(body)}')
    tab = elf.get_section_by_name('.rela'+sec.name)
    rows, refs = [], {}
    for r in tab.iter_relocations():
        dst, name = symbol(elf, tab, r)
        require(dst['st_value'] == 0, 'interior')
        off = r['r_offset']
        rows.append(dict(offset=off, width=4, kind=r['r_info_type'], addend=r['r_addend'], symbol=name))
        if control or r['r_info_type'] != 2 or off in (1684, 3102, 3205):
            continue
        if off in (1696, 3114, 3217):
            refs[off] = definitions[name][:20 if off == 1696 else 22].hex()
        else:
            ref = elf.get_section(dst['st_shndx']) if isinstance(dst['st_shndx'], int) else None
            if off in (1644, 3062, 3165):
                refs[off] = ref.data()[:3 if off == 3062 else 1].hex()
                continue
            if off in (2485, 3384, 3403) and isinstance(dst['st_shndx'], str):
                ref, elf_ref = externals[name]
            else:
                elf_ref = elf
            nested = elf_ref.get_section_by_name('.rela'+ref.name)
            q, = nested.iter_relocations()
            child, method = symbol(elf_ref, nested, q)
            require(q['r_info_type'] == 1 and q['r_addend'] == 0, 'nested relocation')
            if off in (2485, 3001):
                require(q['r_offset'] == 24 and '8Expected3fmt' in method and
                        (('22ReferenceOracleConfigs' in method) == (off != 2485)), 'method')
                refs[off] = [ref.data().hex(), method]
            else:
                require(q['r_offset'] == 0, 'descriptor')
                size, = struct.unpack_from('<Q', ref.data(), 8)
                literal = elf_ref.get_section(child['st_shndx']).data()[child['st_value']:][:size]
                refs[off] = ([ref.data().hex(), literal.decode()] if off == 2478 else
                             [ref.data()[16:].hex(), literal.decode().split('serde_json')[-1]])
    if control:
        return body, rows
    rules = seq['object_frames'](elf, obj, sym, length)
    table = elf.get_section_by_name('.gcc_except_table.'+sym.name).data()
    return sym.name, body, rows, rules, table, refs


DROP, LENGTH = 0x1d9fd90, 230
DROP_SITES = {
    41: (4, 0x1daeb80, '9ErrorCode'),
    141: (9, 0x64df4a0, 'sdallocx'),
    183: (4, 0x24500a0, '10dying_next'),
    218: (9, 0x64df4a0, 'sdallocx'),
    226: (4, 0x63f0a50, '_Unwind_Resume'),
}


def inspect(node, body, rows, start, size, sites):
    require(len(node) == len(body) == size, 'extent')
    require([r['offset'] for r in rows] == sorted(sites), 'sites')
    seen = {}
    for r in rows:
        pos = r['offset']
        kind, addr, role = sites[pos]
        require((r['kind'], r['addend'], r['width']) == (kind, -4, 4), 'RELA')
        require(role in r['symbol'] and seen.setdefault(addr, r['symbol']) == r['symbol'], 'symbol')
        if addr in (0x2d64280, 0x24500a0, 0x1da5f10):
            require(all(s in r['symbol'] for s in ('18ReferenceOracleKey', '27ReferenceOracleConfigChange')), 'row type')
        require(body[pos:pos+4] == bytes(4), 'object')
        require(start+pos+4+struct.unpack_from('<i', node, pos)[0] == addr, 'destination')
    stats = compare(body, node, rows)
    require(stats['relocation_qualified'], 'unmasked')
    return stats


def target(refs, rules, table, cleanup):
    data = NODE.read_bytes()
    require(sha(data) == tier['SHA'], 'digest')
    elf = ELFFile(io.BytesIO(data))
    fdes = {r['start']: r for r in tier['eh_frame_records'](data)[1]}
    slots = {r['r_offset']: r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}

    def read(addr, length):
        off, = elf.address_offsets(addr, length)
        return data[off:off+length]

    def relative(addr):
        r = slots[addr]
        require((r['r_info_type'], r['r_info_sym']) == (8, 0), 'RELATIVE')
        return r['r_addend']

    text = elf.get_section_by_name('.text')
    require(text['sh_addr'] <= VA and VA+SIZE <= text['sh_addr']+text['sh_size'], 'text')
    require(fdes[VA]['end'] == VA+SIZE and fdes[VA]['lsda'] == 0x1dd8b0, 'FDE')
    print(fdes[VA], 'file', hex(next(elf.address_offsets(VA))))
    parent = 0x1f053d0
    require(fdes[parent]['end'] == 0x1f073ac, 'parent')
    calls = [(hex(i.address), i.bytes.hex()) for i in decode(read(parent, 8156), parent)
             if i.mnemonic == 'call' and i.operands[0].type == capstone.CS_OP_IMM
             and i.operands[0].imm == VA]
    require([x[0] for x in calls] == ['0x1f05857', '0x1f065f1'], 'caller')
    print(fdes[parent], calls)
    frames = subprocess.check_output(['readelf', '-wF', NODE], text=True)
    require(seq['frames'](frames, VA, SIZE) == rules, 'CFI')
    require(len(table) == 180 and read(0x1dd8b0, 180) == table, 'LSDA')
    print('CFI rows', len(rules)-1, 'LSDA', table.hex())
    _, _, _, cleanup_rules, cleanup_table, _ = cleanup
    require(fdes[DROP]['end'] == DROP+LENGTH and fdes[DROP]['lsda'] == 0x1c9150, 'drop FDE')
    require(len(cleanup_table) == 16 and read(0x1c9150, 16) == cleanup_table, 'drop LSDA')
    require(seq['frames'](frames, DROP, LENGTH) == cleanup_rules, 'drop CFI')
    print(fdes[DROP], 'file', hex(next(elf.address_offsets(DROP))))
    print('drop CFI rows', len(cleanup_rules)-1, 'LSDA', cleanup_table.hex())
    targets = {a for _, a, _ in DIRECT if a not in (0x63f0a50, DROP)} | {0x24a7c50, 0x5c4f180, 0x2773110}
    for _, slot, role, addr in GOT:
        require(relative(slot) == addr, 'GOT')
        print('GOT', hex(slot), hex(addr), role)
        targets.add(addr)
    plt = 0x63f0a50
    require(read(plt, 2) == b'\xff\x25' and
            plt+6+struct.unpack('<i', read(plt+2, 4))[0] == 0x64ee178, 'PLT')
    rel = elf.get_section_by_name('.rela.plt')
    entry, = (r for r in rel.iter_relocations() if r['r_offset'] == 0x64ee178)
    require(entry['r_info_type'] == 7 and
            elf.get_section(rel['sh_link']).get_symbol(entry['r_info_sym']).name == '_Unwind_Resume', 'import')
    helpers = {}
    for addr in sorted(targets):
        n = fdes[addr]['end'] - addr
        helpers[hex(addr)] = [n, sha(read(addr, n))]
        print(hex(addr), n, helpers[hex(addr)][1])
    for off, value in refs.items():
        addr = EXPECTED[off][1]
        if off in (1644, 1696, 3062, 3114, 3165, 3217):
            literal = bytes.fromhex(value)
            require(read(addr, len(literal)) == literal, 'literal')
        elif off == 2478:
            require(read(addr, 16).hex() == value[0] and relative(addr) == 0x5d5376 and
                    read(0x5d5376, 45) == value[1].encode() == b'struct ReferenceOracleConfigs with 2 elements',
                    'length text')
        elif off in (2485, 3001):
            method = 0x5c4f180 if off == 2485 else 0x2773110
            require(read(addr, 32).hex() == value[0] and relative(addr+24) == method, 'vtable')
        else:
            suffix, src, dst, column = {
                0x64229e8: ('read.rs', 597, 570, 9), 0x6424440: ('de.rs', 1838, 1838, 17),
                0x6424458: ('de.rs', 1849, 1849, 17)}[addr]
            length, line, col = struct.unpack('<QII', read(addr+8, 16))
            require(read(relative(addr), length).endswith(('/serde_json/src/'+suffix).encode())
                    and (line, col) == (dst, column) and value[1].endswith('/src/'+suffix)
                    and bytes.fromhex(value[0]) == struct.pack('<II', src, column), 'location')
            print('location', hex(addr), suffix, src, '->', dst, col)
    code = read(0x2773110, 25)
    require(code[11:14] == b'\x48\x8d\x35' and
            0x2773122+struct.unpack_from('<i', code, 14)[0] == 0x7c8753 and
            code[18:] == b'\xba\x1d\0\0\0\xff\xe0' and
            read(0x7c8753, 29) == b'struct ReferenceOracleConfigs', 'Expected')
    return read(VA, SIZE), read(DROP, LENGTH), helpers


def clean(control=False):
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        return build(Path(tmp).resolve(), control)


def main():
    print('RE-007 #3916 risk node #115', tier['SHA'], capstone.__version__, elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True).strip())
    print(subprocess.check_output(['readelf', '--version'], text=True).splitlines()[0])
    print(FLAGS, CMD, 'lock', sha((BASE/'Cargo.lock').read_bytes()))
    first = clean()
    require(first == clean(), 'repeat')
    reader, cleanup = first[VA], first[DROP]
    print('Two clean builds identical', reader[0], cleanup[0])
    node, drop, helpers = target(reader[5], reader[3], reader[4], cleanup)
    for r in reader[2]:
        if EXPECTED[r['offset']][1] == DROP:
            require(r['symbol'].removeprefix('.text.') == cleanup[0], 'cross edge')
    for off, other in [(2332, 41), (1512, 141), (1847, 183), (3518, 226)]:
        require(next(r for r in reader[2] if r['offset'] == off)['symbol'] ==
                next(r for r in cleanup[2] if r['offset'] == other)['symbol'], 'shared helper')
    records = {}
    for addr, size, actual, build_result, sites, bad, callers in [
            (VA, SIZE, node, reader, EXPECTED, (0, 0x18a, 0x1f3, 0x1fd, 0x2c0, 0xe03),
             [0x1f05857, 0x1f065f1]),
            (DROP, LENGTH, drop, cleanup, DROP_SITES, (0, 16, 32, 46, 129, 182),
             [0x1f3a7fd, 0x1f3a80f, 0x1f3a821, 0x1f3a833])]:
        name, body, rows, rules, table, refs = build_result
        stats = inspect(actual, body, rows, addr, size, sites)
        print(hex(addr), stats)
        reject, flip = tier['reject'], tier['flip']
        def check(reason, node_bytes, operands):
            reject(reason, inspect, node_bytes, body, operands, addr, size, sites)
        for off in sites:
            check('destination', flip(actual, off), rows)
        for off in bad:
            check('unmasked', flip(actual, off), rows)
        check('extent', actual[:-1], rows)
        check('sites', actual, rows[:-1])
        check('RELA', actual, [dict(rows[0], addend=0), *rows[1:]])
        check('symbol', actual, [dict(rows[0], symbol='unbound'), *rows[1:]])
        print('Rejected', len(rows)+10, 'mutations')
        records[hex(addr)] = dict(target_sha256=tier['SHA'], start=addr, end=addr+size,
            callers=callers, target_body_sha256=sha(actual), source_body_sha256=sha(body),
            symbol=name, relocations=rows, destinations={k: hex(v[1]) for k, v in sites.items()},
            comparison=stats, cfi=rules, lsda=table.hex(), refs=refs)
    records[hex(VA)]['joint_helper_pins'] = helpers
    if '--control' in sys.argv:
        alternate = clean(True)
        for addr, expected in [(VA, 3512), (DROP, 131)]:
            variant, operands = alternate[addr]
            require(len(variant) == expected, 'no iterator user')
            print('Without Iter::next', hex(addr), len(variant), sha(variant), len(operands))
    for file, data in [('reader.bin', reader[1]), ('drop.bin', cleanup[1]),
                       ('records.json', (json.dumps(records, indent=2)+'\n').encode())]:
        if '--write' in sys.argv:
            (HERE/file).write_bytes(data)
        require((HERE/file).read_bytes() == data, file)
        print(file, sha(data))


if __name__ == '__main__':
    main()
