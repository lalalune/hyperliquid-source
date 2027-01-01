"""RE-007 #3916. Static OracleSnapshot JSON reader comparison for #115."""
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
VA, SIZE = 0x1f41c00, 1873
CMD = 'cargo +1.95.0 rustc --bin json_struct_readers --offline --locked --release --quiet -- -Csave-temps -Clinker=true'
FLAGS = '-Csymbol-mangling-version=v0'
# (operand sites, destination or GOT slot, symbol fragment)
DIRECT = [
    ((108, 772, 1399, 1431, 1602), 0x1d75420, '10peek_error'),
    ((223,), 0x1db9350, '12has_next_key'),
    ((443,), 0x1d75560, '12ignore_value'),
    ((588, 811), 0x1e36a00, '15deserialize_seq'),
    ((716,), 0x1dbe700, '16has_next_element'),
    ((887,), 0x1d77cf0, '7end_seq'),
    ((926, 1260), 0x1daeb80, '9ErrorCode'),
    ((1082, 1540), 0x2e31fb0, '6custom'),
    ((1134,), 0x1d77b70, '7end_map'),
    ((1290,), 0x2cf8390, '12fix_position'),
    ((1334,), 0x2cf1300, '14invalid_length'),
    ((1461,), 0x1d76fd0, '17peek_invalid_type'),
    ((1758, 1774, 1790, 1806), 0x1d9a2b0, '13drop_in_place'),
    ((1869,), 0x63f0a50, '_Unwind_Resume')]
GOT = [
    ((298,), 0x64e08f8, '7StrReadNtB5_4Read9parse_str', 0x5c56b60),
    ((993, 1211, 1276, 1861), 0x64df4a0, 'sdallocx', 0x635de30),
    ((1625, 1664, 1679, 1708), 0x64df520, '24panic_const_add_overflow', 0x1681da0),
    ((1638, 1651), 0x64df848, '24panic_const_sub_overflow', 0x1681e40),
    ((1814,), 0x64df4c0, '16panic_in_cleanup', 0x1680cab)]
DATA = [
    ((1025, 1487), 0x459fb8, 'anon.'),
    ((1056, 1518), 0x24a7c50, '7Display3fmt'),
    ((1068,), 0x4325c4, 'anon.'),
    ((1320,), 0x6422208, 'anon.'),
    ((1327,), 0x6420058, 'anon.'),
    ((1448,), 0x6426430, 'anon.'),
    ((1530,), 0x43351a, 'anon.'),
    ((1619, 1702), 0x64229e8, 'anon.'),
    ((1632, 1673), 0x6424458, 'anon.'),
    ((1645, 1658), 0x6424440, 'anon.')]
EXPECTED = {off: (kind, addr, role) for kind, group in [(2, DATA), (4, DIRECT), (9, GOT)]
            for sites, addr, role, *_ in group for off in sites}


def symbol(elf, tab, r):
    dst = elf.get_section(tab['sh_link']).get_symbol(r['r_info_sym'])
    return dst, dst.name or elf.get_section(dst['st_shndx']).name


def build(out, control=False):
    shutil.copytree(BASE/'src', out/'src')
    shutil.copyfile(BASE/'Cargo.lock', out/'Cargo.lock')
    manifest = (BASE/'Cargo.toml').read_text().replace('"../', '"' + str(BASE.parent) + '/')
    (out/'Cargo.toml').write_text(manifest)
    if control:
        path = out/'src/main.rs'
        path.write_text(path.read_text().replace('StrRead', 'SliceRead'))
    shutil.copyfile(HERE/'lib.rs', out/'src/lib.rs')
    path = out/'src/main.rs'
    path.write_text(path.read_text().replace('structs::all();', 'structs::all(); structs::extra();'))
    path = out/'src/first.rs'
    path.write_text(path.read_text() + (HERE/'root.rs').read_text())
    env = dict(os.environ, CARGO_HOME=str(out/'home'), CARGO_TARGET_DIR=str(out/'target'),
               CARGO_INCREMENTAL='0', CARGO_BUILD_JOBS='2', RUSTFLAGS=FLAGS)
    env.pop('CARGO_ENCODED_RUSTFLAGS', None)
    subprocess.run(CMD.split(), cwd=out, env=env, check=True)
    found, definitions = [], {}
    for obj in (out/'target/release/deps').glob('json_struct_readers-*.rcgu.o'):
        data = obj.read_bytes()
        if not data.startswith(b'\x7fELF'):
            continue
        elf = ELFFile(io.BytesIO(data))
        for sym in elf.get_section_by_name('.symtab').iter_symbols():
            if not isinstance(sym['st_shndx'], int):
                continue
            if sym.name.startswith('anon.'):
                definitions[sym.name] = elf.get_section(sym['st_shndx']).data()[sym['st_value']:]
            if sym['st_info']['type'] == 'STT_FUNC' and all(
                    s in sym.name for s in ('14OracleSnapshot', '10serde_json2de')) and (
                    '18deserialize_struct' in sym.name or '15deserialize_seq' in sym.name):
                found.append((elf, obj, sym))
    result = {}
    for elf, obj, sym in found:
        addr = VA if '18deserialize_struct' in sym.name else PARENT
        require(addr not in result, 'ambiguous symbol')
        result[addr] = extract(elf, obj, sym, definitions, control, addr)
    require(set(result) == {PARENT, VA}, 'both symbols')
    return result


def extract(elf, obj, sym, definitions, control, addr):
    length = SIZE if addr == VA else LENGTH
    sec = elf.get_section(sym['st_shndx'])
    body = sec.data()
    require(sym['st_size'] == len(body) == length and sym['st_value'] == 0, 'object extent')
    tab = elf.get_section_by_name('.rela'+sec.name)
    rows, refs = [], {}
    for r in tab.iter_relocations():
        dst, name = symbol(elf, tab, r)
        require(dst['st_value'] == 0, 'interior')
        off = r['r_offset']
        rows.append(dict(offset=off, width=4, kind=r['r_info_type'], addend=r['r_addend'], symbol=name))
        if control or r['r_info_type'] != 2 or off in (1056, 1518):
            continue
        if off in (1068, 1530):
            refs[off] = definitions[name][:20 if off == 1068 else 22].hex()
        else:
            ref = elf.get_section(dst['st_shndx'])
            if off in (1025, 1487):
                refs[off] = ref.data()[:4].hex()
                continue
            nested = elf.get_section_by_name('.rela'+ref.name)
            q, = nested.iter_relocations()
            child, method = symbol(elf, nested, q)
            require(q['r_info_type'] == 1 and q['r_addend'] == 0, 'nested relocation')
            if off in (1327, 1448, 762, 938, 2015, 2095):
                require(q['r_offset'] == 24 and '8Expected3fmt' in method and
                        (('14OracleSnapshot' in method) == (off != 1327)), 'method')
                refs[off] = [ref.data().hex(), method]
            else:
                require(q['r_offset'] == 0, 'descriptor')
                size, = struct.unpack_from('<Q', ref.data(), 8)
                literal = elf.get_section(child['st_shndx']).data()[child['st_value']:][:size]
                refs[off] = ([ref.data().hex(), literal.decode()] if off == 1320 else
                             [ref.data()[16:].hex(), literal.decode().split('serde_json')[-1]])
    if control:
        return body, rows
    rules = seq['object_frames'](elf, obj, sym, length)
    table = elf.get_section_by_name('.gcc_except_table.'+sym.name).data()
    return sym.name, body, rows, rules, table, refs


PARENT, LENGTH = 0x1e2aa20, 2450
HISTORY = {
    4: [
        ((125, 1022, 2073), 0x1d75420, '10peek_error'),
        ((361, 568, 655), 0x1dbe700, '16has_next_element'),
        ((617,), 0x1e3e040, '8DateTime'),
        ((691,), VA, '18deserialize_struct'),
        ((767, 943), 0x2cf1300, '14invalid_length'),
        ((827, 1477), 0x1d77cf0, '7end_seq'),
        ((1131, 1652), 0x1daeb80, '9ErrorCode'),
        ((1224, 1902), 0x2cf8390, '12fix_position'),
        ((2028, 2110), 0x1d76fd0, '17peek_invalid_type'),
        ((2288, 2446), 0x63f0a50, '_Unwind_Resume'),
        ((2304, 2325), 0x1da5b70, '6Result'),
        ((2387, 2407), 0x1d9fd20, '6Result'),
        ((2438,), 0x1d9e0f0, '8VecDeque')],
    9: [
        ((916,), 0x64e2780, '4grow'),
        ((1157, 1198, 1359, 1444, 1588, 1668, 1812, 1879, 1948, 2280, 2372), 0x64df4a0, 'sdallocx'),
        ((2165, 2205, 2220, 2246), 0x64df520, '24panic_const_add_overflow'),
        ((2185, 2233), 0x64df848, '24panic_const_sub_overflow'),
        ((2333, 2415), 0x64df4c0, '16panic_in_cleanup')],
    2: [
        ((762, 938, 2015), 0x6420618, 'anon.'),
        ((2095,), 0x6422cc0, 'anon.'),
        ((2159, 2214), 0x64229e8, 'anon.'),
        ((2179, 2199, 2227, 2240), 0x6422b68, 'anon.')]}
PARENT_SITES = {off: (kind, addr, role) for kind, group in HISTORY.items()
                for sites, addr, role in group for off in sites}


def inspect(node, body, rows, start, size, sites):
    require(len(node) == len(body) == size, 'extent')
    require([r['offset'] for r in rows] == sorted(sites), 'sites')
    seen = {}
    for r in rows:
        pos = r['offset']
        kind, addr, role = sites[pos]
        require((r['kind'], r['addend'], r['width']) == (kind, -4, 4), 'RELA')
        require(role in r['symbol'] and seen.setdefault(addr, r['symbol']) == r['symbol'], 'symbol')
        if addr in (0x1e36a00, 0x1d9a2b0):
            require(all(s in r['symbol'] for s in ('13OracleKindMap', '8OraclePx')), 'row type')
        require(body[pos:pos+4] == bytes(4), 'object')
        require(start+pos+4+struct.unpack_from('<i', node, pos)[0] == addr, 'destination')
    stats = compare(body, node, rows)
    require(stats['relocation_qualified'], 'unmasked')
    return stats


def target(refs, rules, table, history):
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
    require(fdes[VA]['end'] == VA+SIZE and fdes[VA]['lsda'] == 0x1ddf28, 'FDE')
    print(fdes[VA], 'file', hex(next(elf.address_offsets(VA))))
    parent = 0x1e2aa20
    require(fdes[parent]['end'] == 0x1e2b3b2, 'parent')
    calls = [(hex(i.address), i.bytes.hex()) for i in decode(read(parent, 2450), parent)
             if i.mnemonic == 'call' and i.operands[0].type == capstone.CS_OP_IMM
             and i.operands[0].imm == VA]
    require([x[0] for x in calls] == ['0x1e2acd2'], 'caller')
    print(fdes[parent], calls)
    frames = subprocess.check_output(['readelf', '-wF', NODE], text=True)
    require(seq['frames'](frames, VA, SIZE) == rules, 'CFI')
    require(len(table) == 132 and read(0x1ddf28, 132) == table, 'LSDA')
    print('CFI rows', len(rules)-1, 'LSDA', table.hex())
    _, _, _, history_rules, history_table, history_refs = history
    require(fdes[parent]['lsda'] == 0x1d1050 and len(history_table) == 148 and
            read(0x1d1050, 148) == history_table, 'history LSDA')
    require(seq['frames'](frames, parent, LENGTH) == history_rules, 'history CFI')
    print('history CFI rows', len(history_rules)-1, 'LSDA', history_table.hex())
    for start, end, site in ((0x1d70a50, 0x1d70abc, 0x1d70a92), (0x1d7f620, 0x1d9243f, 0x1d82abd)):
        require(fdes[start]['end'] == end, 'history caller extent')
        ops = {i.address: i for i in decode(read(start, end-start), start)}
        require(ops[site].bytes[0] == 0xe8 and ops[site].operands[0].imm == parent, 'history call')
        print('history caller', hex(start), hex(end), hex(site), ops[site].bytes.hex())
    require(relative(0x64e2780) == 0x455d100, 'deque growth')
    for off, (raw, role) in history_refs.items():
        addr = PARENT_SITES[off][1]
        if addr in (0x6420618, 0x6422cc0):
            method, literal, msg = ((0x26a13d0, 0x5f3f54, b'a tuple of size 2') if addr == 0x6420618
                                    else (0x26a13f0, 0x5f3f65, b'a sequence'))
            require(read(addr, 32).hex() == raw and relative(addr+24) == method, 'history vtable')
            code = read(method, 25)
            require(code[11:14].hex() == '488d35' and
                    method+18+struct.unpack_from('<i', code, 14)[0] == literal and
                    code[18:] == bytes([0xba, len(msg), 0, 0, 0, 0xff, 0xe0]) and
                    read(literal, len(msg)) == msg, 'tuple or sequence')
        else:
            src, dst, col, path = ((597, 570, 9, 'read.rs') if addr == 0x64229e8
                                    else (1750, 1750, 17, 'de.rs'))
            n, line, column = struct.unpack('<QII', read(addr+8, 16))
            require((line, column) == (dst, col) and role.endswith('/src/'+path)
                    and read(relative(addr), n).endswith(('/serde_json/src/'+path).encode())
                    and raw == struct.pack('<II', src, col).hex(), 'history Location')
    targets = {a for _, a, _ in DIRECT if a != 0x63f0a50} | {0x24a7c50, 0x5c4f180, 0x2d4a5b0}
    targets.update({0x26a13d0, 0x26a13f0, 0x455d100, 0x1e3e040, 0x1da5b70, 0x1d9fd20, 0x1d9e0f0})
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
        if off in (1025, 1068, 1487, 1530):
            literal = bytes.fromhex(value)
            require(read(addr, len(literal)) == literal, 'literal')
        elif off == 1320:
            require(read(addr, 16).hex() == value[0] and relative(addr) == 0x5d4551 and
                    read(0x5d4551, 36) == value[1].encode() == b'struct OracleSnapshot with 1 element',
                    'length text')
        elif off in (1327, 1448):
            method = 0x5c4f180 if off == 1327 else 0x2d4a5b0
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
    code = read(0x2d4a5b0, 25)
    require(code[11:14] == b'\x48\x8d\x35' and
            0x2d4a5c2+struct.unpack_from('<i', code, 14)[0] == 0x7a0520 and
            code[18:] == b'\xba\x15\0\0\0\xff\xe0' and
            read(0x7a0520, 21) == b'struct OracleSnapshot', 'Expected')
    return read(VA, SIZE), read(PARENT, LENGTH), helpers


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
    reader, history = first[VA], first[PARENT]
    print('Two clean builds identical', reader[0], history[0])
    node, parent, helpers = target(reader[5], reader[3], reader[4], history)
    require(next(r for r in history[2] if r['offset'] == 691)['symbol'] == reader[0], 'cross edge')
    records = {}
    for addr, size, actual, build_result, sites, bad, callers in [
            (VA, SIZE, node, reader, EXPECTED, (0, 0x142, 0x14a, 0x3d3, 0x534, 0x730), [0x1e2acd2]),
            (PARENT, LENGTH, parent, history, PARENT_SITES, (0, 371, 616, 690, 914, 2445),
             [0x1d70a92, 0x1d82abd])]:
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
        for addr, actual in [(VA, node), (PARENT, parent)]:
            variant, operands = alternate[addr]
            before = compare(variant, actual, operands)
            require(not before['relocation_qualified'], 'reader control')
            print('SliceRead', hex(addr), sha(variant), before)
    for file, data in [('reader.bin', reader[1]), ('history.bin', history[1]),
                       ('records.json', (json.dumps(records, indent=2, sort_keys=True)+'\n').encode())]:
        if '--write' in sys.argv:
            (HERE/file).write_bytes(data)
        require((HERE/file).read_bytes() == data, file)
        print(file, sha(data))


if __name__ == '__main__':
    main()
