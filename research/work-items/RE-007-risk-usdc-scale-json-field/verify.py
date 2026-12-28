"""RE-007 #3916. Clearinghouse field 14 JSON sequence reader, static comparison."""
import shutil
import io
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
seq = runpy.run_path('research/work-items/RE-007-risk-clearinghouse-seq-read/verify.py')
tier, pair, require, sha, compare, decode, NODE = (seq[k] for k in
    ('tier', 'pair', 'require', 'sha', 'compare', 'decode', 'NODE'))
VA, SIZE = 0x1d6e660, 116
PARENT, LOOK, TUPLE = 0x1f5e410, 0x1dbe700, 0x1f9daa0


def extract(elf, section):
    tab = elf.get_section_by_name('.rela'+section.name)
    symbols = elf.get_section(tab['sh_link'])
    rows = []
    for r in tab.iter_relocations():
        dst = symbols.get_symbol(r['r_info_sym'])
        require(dst['st_value'] == 0, 'interior symbol')
        rows.append(dict(offset=r['r_offset'], width=4, kind=r['r_info_type'],
                         addend=r['r_addend'], symbol=dst.name or elf.get_section(dst['st_shndx']).name))
    return rows


BASE = Path('research/work-items/RE-002-node115-elf-json-struct-readers').resolve()
CMD = 'cargo +1.95.0 rustc --bin json_struct_readers --offline --locked --release --quiet -- -Csave-temps -Clinker=true'
FLAGS = '-Csymbol-mangling-version=v0'


def build():
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        out = Path(tmp).resolve()
        shutil.copytree(BASE/'src', out/'src')
        shutil.copyfile(BASE/'Cargo.lock', out/'Cargo.lock')
        manifest = (BASE/'Cargo.toml').read_text(encoding="utf-8").replace('"../', '"' + str(BASE.parent) + '/')
        (out/'Cargo.toml').write_text(manifest, encoding="utf-8")
        shutil.copyfile(HERE/'lib.rs', out/'src/lib.rs')
        path = out/'src/main.rs'
        path.write_text(path.read_text(encoding="utf-8").replace('structs::all();', 'structs::all(); structs::extra();'), encoding="utf-8")
        path = out/'src/first.rs'
        path.write_text(path.read_text(encoding="utf-8") + (HERE/'root.rs').read_text(encoding="utf-8"), encoding="utf-8")
        env = dict(os.environ, CARGO_HOME=str(out/'home'), CARGO_TARGET_DIR=str(out/'target'),
                   CARGO_BUILD_JOBS='2', CARGO_INCREMENTAL='0', RUSTFLAGS=FLAGS)
        env.pop('CARGO_ENCODED_RUSTFLAGS', None)
        subprocess.run(CMD.split(), cwd=out, env=env, check=True)
        found = {}
        for obj in (out/'target/release/deps').glob('json_struct_readers-*.rcgu.o'):
            data = obj.read_bytes()
            if not data.startswith(b'\x7fELF'):
                continue
            elf = ELFFile(io.BytesIO(data))
            for sym in elf.get_section_by_name('.symtab').iter_symbols():
                if sym['st_info']['type'] != 'STT_FUNC' or not sym['st_size'] or '7StrRead' not in sym.name:
                    continue
                if '10read_scale' in sym.name:
                    addr, size = VA, SIZE
                elif '16has_next_element' in sym.name:
                    addr, size = LOOK, 303
                elif '24deserialize_tuple_struct' in sym.name and '17UsdcNtlScaleSerde' in sym.name:
                    addr, size = TUPLE, 728
                else:
                    continue
                section = elf.get_section(sym['st_shndx'])
                body = section.data()
                require(addr not in found and len(body) == sym['st_size'] == size and
                        sym['st_value'] == 0, 'extent')
                rules = seq['object_frames'](elf, obj, sym, size)
                table = elf.get_section_by_name('.gcc_except_table.'+sym.name)
                found[addr] = sym.name, body, extract(elf, section), rules, table.data() if table else None
        require(set(found) == {VA, LOOK, TUPLE}, 'build')
        return found


def inspect(node, body, rows):
    require(len(node) == len(body) == SIZE, 'extent')
    require(len(rows) == 2, 'count')
    for r, pos, dest, role in zip(rows, (17, 65), (LOOK, TUPLE),
                                 ('16has_next_element', '24deserialize_tuple_struct')):
        require((r['offset'], r['width'], r['kind'], r['addend']) == (pos, 4, 4, -4), 'RELA')
        require(role in r['symbol'] and '7StrRead' in r['symbol'], 'role')
        require(body[pos-1:pos+4] == b'\xe8'+bytes(4), 'object')
        require(VA+pos+4+struct.unpack_from('<i', node, pos)[0] == dest, 'destination')
    stats = compare(body, node, rows)
    require(stats['relocation_qualified'], 'drift')
    return stats


# Actual object relocation sites, target VAs (GOT slot for type 9), role.
OPERANDS = {
    LOOK: {
        104: (4, 0x1d75420, '10peek_error'),
        293: (2, 0x64229e8, 'anon.'),
        299: (9, 0x64df520, '24panic_const_add_overflow'),
    },
    TUPLE: {
        107: (4, 0x1d75420, '10peek_error'),
        191: (4, LOOK, '16has_next_element'),
        224: (4, 0x1e24050, '15deserialize_f64'),
        276: (4, 0x1d77cf0, '7end_seq'),
        340: (4, LOOK, '16has_next_element'),
        375: (4, 0x1d77620, '15deserialize_u64'),
        427: (4, 0x2cf8390, '12fix_position'),
        467: (2, 0x6421dc8, 'anon.'),
        474: (2, 0x6420058, 'anon.'),
        481: (4, 0x2cf1300, '14invalid_length'),
        513: (2, 0x6421dc8, 'anon.'),
        520: (2, 0x6420058, 'anon.'),
        530: (4, 0x2cf1300, '14invalid_length'),
        545: (2, 0x6423120, 'anon.'),
        558: (4, 0x1d76fd0, '17peek_invalid_type'),
        591: (4, 0x1daeb80, '9ErrorCode'),
        607: (9, 0x64df4a0, 'sdallocx'),
        619: (2, 0x64229e8, 'anon.'),
        625: (9, 0x64df520, '24panic_const_add_overflow'),
        632: (2, 0x6422b68, 'anon.'),
        638: (9, 0x64df848, '24panic_const_sub_overflow'),
        645: (2, 0x6422b68, 'anon.'),
        651: (9, 0x64df520, '24panic_const_add_overflow'),
        672: (9, 0x64df4a0, 'sdallocx'),
        680: (4, 0x63f0a50, '_Unwind_Resume'),
        694: (4, 0x1d92520, '6Result'),
        710: (4, 0x1d92520, '6Result'),
        718: (4, 0x63f0a50, '_Unwind_Resume'),
        724: (9, 0x64df4c0, '16panic_in_cleanup'),
    },
}


def helper(addr, node, body, rows):
    require([r['offset'] for r in rows] == list(OPERANDS[addr]), 'helper offsets')
    for r in rows:
        pos = r['offset']
        kind, dst, role = OPERANDS[addr][pos]
        require((r['width'], r['kind'], r['addend']) == (4, kind, -4)
                and role in r['symbol'] and body[pos:pos+4] == bytes(4), 'helper operand')
        require(addr+pos+4+struct.unpack_from('<i', node, pos)[0] == dst, 'helper destination')
        if addr == TUPLE and pos == 375:
            require('5implsj' in r['symbol'], 'usize visitor')
    stats = compare(body, node, rows)
    require(stats['relocation_qualified'], 'helper drift')
    return stats


def target():
    data = NODE.read_bytes()
    require(sha(data) == tier['SHA'], 'digest')
    elf = ELFFile(io.BytesIO(data))
    fdes = {r['start']: r for r in tier['eh_frame_records'](data)[1]}
    slots = {r['r_offset']: r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}

    def read(addr, n):
        offset, = elf.address_offsets(addr, n)
        return data[offset:offset+n]

    text = elf.get_section_by_name('.text')
    require(text['sh_addr'] <= VA and VA+SIZE <= text['sh_addr']+text['sh_size'], 'text')
    for addr, length in [(VA, SIZE), (PARENT, 0x1f62ecc-PARENT), (LOOK, 303), (TUPLE, 728)]:
        require(fdes[addr]['end'] == addr+length, 'FDE')
        print(fdes[addr], 'file', hex(next(elf.address_offsets(addr, length))))
    require(fdes[VA]['lsda'] is None, 'LSDA')
    ins = {i.address: i for addr in (PARENT, VA, TUPLE)
           for i in decode(read(addr, fdes[addr]['end']-addr), addr)}
    for site, dest in [(0x1f62436, VA), (VA+16, LOOK), (VA+64, TUPLE),
                       (0x1f9db5e, LOOK), (0x1f9dbf3, LOOK), (0x1f629ea, 0x2cf1300),
                       (0x1f9dc80, 0x2cf1300), (0x1f9dcb1, 0x2cf1300)]:
        require(ins[site].bytes[0] == 0xe8 and ins[site].operands[0].imm == dest, 'call')
        print('call', hex(site), ins[site].bytes.hex(), hex(dest))
    for site, slot, expected in [
            (0x1f629d7, 0x6422198, b'struct Clearinghouse with 19 elements'),
            (0x1f9dc70, 0x6421dc8, b'tuple struct UsdcNtlScaleSerde with 2 elements'),
            (0x1f9dc9e, 0x6421dc8, b'tuple struct UsdcNtlScaleSerde with 2 elements')]:
        r = slots[slot]
        require(ins[site].bytes[:3] == b'\x48\x8d\x35' and site+7+ins[site].disp == slot, 'xref')
        require((r['r_info_type'], r['r_info_sym']) == (8, 0), 'relative')
        length, = struct.unpack('<Q', read(slot+8, 8))
        require(read(r['r_addend'], length) == expected, 'literal')
        print(hex(site), ins[site].bytes.hex(), hex(slot), hex(r['r_addend']), expected)
    require(read(0x1f62443, 4).hex() == '4883f802' and ins[0x1f62447].mnemonic == 'jne'
            and ins[0x1f62447].operands[0].imm == 0x1f624e0, 'error tag')
    require(read(0x1f624e0, 3).hex() == '83f801' and ins[0x1f624e3].mnemonic == 'jne'
            and ins[0x1f624e3].operands[0].imm == 0x1f629d7 and
            read(0x1f629e5, 5).hex() == 'bf0e000000', 'missing')
    require(read(0x1f624e9, 18).hex() == 'f20f108424a8010000f20f118424c8000000' and
            read(0x1f9dc7e, 2).hex() == '31ff' and read(0x1f9dcac, 5).hex() == 'bf01000000',
            'value and inner indices')
    from clearinghouse_fields_115 import bind
    field = bind(data)['clearinghouse']['fields'][14]
    require(field['name'] == 'usdc_ntl_scale', 'key')
    print(field, read(0x1f62443, 10).hex(), read(0x1f624e0, 27).hex(), read(0x1f629e5, 5).hex())
    work = Path('research/work-items')
    linked = work/'RE-002-node115-json-container-lookahead-link/linked-code.bin'
    require(linked.read_bytes()[2026:2329] == read(LOOK, 303), 'lookahead')
    prev = work/'RE-001-node115-vendored-p05-json-access'
    w = json.loads((prev/'census.json').read_bytes())['windows'][52]
    prior = (prev/'bodies.bin').read_bytes()[w['offset']:w['offset']+728]
    stats = compare(prior, read(TUPLE, 728), w['relocations'])
    require(w['start'] == TUPLE and sha(prior) == w['body_sha256'] and
            stats['relocation_qualified'], 'tuple')
    print('earlier callees', sha(read(LOOK, 303)), sha(prior), stats['raw_equal_bytes'],
          stats['equal_non_relocation_bytes'], len(w['relocations']))
    # The same-size unsigned readers differ in their referenced Expected tables.
    for addr, size, offset, packet, site in [
            (0x1e24050, 370, 0, 'primitive-visitors', 0x1f9db7f),
            (0x1d77620, 389, 778, 'number-visitors', 0x1f9dc16),
            (0x1d77cf0, 256, 2986, 'parser-terminators', 0x1f9dbb3),
            (0x1d75420, 102, 607, 'reader-error-copies', 0x1f9db0a)]:
        require(ins[site].bytes[0] == 0xe8 and ins[site].operands[0].imm == addr, 'inner edge')
        linked = work/f'RE-002-node115-json-{packet}-link/linked-code.bin'
        require(fdes[addr]['end'] == addr+size and
                read(addr, size) == linked.read_bytes()[offset:offset+size], 'linked helper')
        print('linked', packet, hex(site), ins[site].bytes.hex(), hex(addr), size, sha(read(addr, size)))
    for addr, tables, fmt, literal, expected in [
            (0x1d77620, (0x6435570, 0x6420000, 0x6420000), 0x26a1c00, 0x94518f, b'usize'),
            (0x1d772e0, (0x6434a30, 0x641ff40, 0x641ff40), 0x26a1720, 0x94518c, b'u64')]:
        require(fdes[addr]['end'] == addr+389, 'number extent')
        refs = {op.address: op for op in decode(read(addr, 389), addr)}
        for offset, vt in zip((265, 302, 351), tables):
            op = refs[addr+offset]
            require(op.bytes[:3] == b'\x48\x8d\x15' and op.address+7+op.disp == vt, 'table xref')
            r = slots[vt+24]
            require((r['r_info_type'], r['r_info_sym'], r['r_addend']) == (8, 0, fmt)
                    and read(vt, 24) == struct.pack('<QQQ', 0, 0, 1), 'Expected table')
        code = read(fmt, 25)
        require(code[:14].hex() == '488b3e488b4608488b4018488d35' and
                fmt+18+struct.unpack_from('<i', code, 14)[0] == literal and
                code[18:] == b'\xba'+struct.pack('<I', len(expected))+b'\xff\xe0'
                and read(literal, len(expected)) == expected, 'formatter')
        print('number', hex(addr), list(map(hex, tables)), hex(fmt), code.hex(), hex(literal), expected)
    require(fdes[LOOK]['lsda'] is None and fdes[TUPLE]['lsda'] == 0x1e23d8, 'helper LSDA')
    for slot, dst in [(0x64df4a0, 0x635de30), (0x64df520, 0x1681da0),
                      (0x64df848, 0x1681e40), (0x64df4c0, 0x1680cab)]:
        r = slots[slot]
        require((r['r_info_type'], r['r_info_sym'], r['r_addend']) == (8, 0, dst), 'GOT')
        print('GOT', hex(slot), hex(dst))
    return read(VA, SIZE), {LOOK: read(LOOK, 303), TUPLE: read(TUPLE, 728)}, read(0x1e23d8, 64)


def main():
    print('RE-007 #3916 risk node #115', tier['SHA'], capstone.__version__, elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True).strip())
    print(subprocess.check_output(['readelf', '--version'], text=True).splitlines()[0])
    print(FLAGS, CMD)
    node, helpers, lsda = target()
    first = build()
    require(first == build(), 'repeat')
    name, body, rows, rules, table = first[VA]
    require(table is None and first[LOOK][4] is None and first[TUPLE][4] == lsda, 'tables')
    require([r['symbol'] for r in rows] == [first[a][0] for a in (LOOK, TUPLE)], 'callee symbols')
    sizes = [len(first[a][1]) for a in (LOOK, TUPLE)]
    print('Two clean builds identical', name, 'helper sizes', sizes)
    print('node', node.hex(), 'object', body.hex())
    stats = inspect(node, body, rows)
    frames = subprocess.check_output(['readelf', '-wF', NODE], text=True)
    require(seq['frames'](frames, VA, SIZE) == rules, 'CFI')
    print(stats, 'CFI rows', len(rules)-1)
    reject, flip = tier['reject'], tier['flip']
    for offset in (17, 65):
        reject('destination', inspect, flip(node, offset), body, rows)
    for offset in (69, 72, 73):
        reject('drift', inspect, flip(node, offset), body, rows)
    for offset in (0, 25, 56, 115):
        reject('drift', inspect, flip(node, offset), body, rows)
    reject('extent', inspect, node[:-1], body, rows)
    reject('count', inspect, node, body, rows[:1])
    reject('RELA', inspect, node, body, [dict(rows[0], addend=0), rows[1]])
    baseline = (HERE/'baseline/field.bin').read_bytes()
    require(compare(baseline, node, rows)['non_relocation_difference_offsets'] == [69, 72, 73],
            'baseline')
    reject('drift', inspect, node, baseline, rows)
    observed = {}
    for addr, target_body in helpers.items():
        symbol, code, fields, cfi, table = first[addr]
        require(seq['frames'](frames, addr, len(code)) == cfi, 'helper CFI')
        result = helper(addr, target_body, code, fields)
        for field in fields:
            reject('helper destination', helper, addr, flip(target_body, field['offset']), code, fields)
        reject('helper drift', helper, addr, flip(target_body, 0), code, fields)
        print(hex(addr), 'CFI', len(cfi)-1, 'LSDA', table.hex() if table else None)
        print('node', target_body.hex(), 'object', code.hex())
        print(result)
        observed[hex(addr)] = dict(symbol=symbol, target_sha256=sha(target_body),
                                   object_sha256=sha(code), relocations=fields, cfi=cfi,
                                   lsda=table.hex() if table else None, comparison=result)
    print('Rejected 12 outer mutations, the prior build and 34 helper mutations.')
    record = dict(target_sha256=tier['SHA'], start=VA, end=VA+SIZE, parent=PARENT,
                  site=0x1f62436, targets=[LOOK, TUPLE], object_helper_sizes=sizes,
                  target_body_sha256=sha(node), source_body_sha256=sha(body), symbol=name,
                  relocations=rows, comparison=stats, cfi=rules, helpers=observed)
    for file, data in [('field.bin', body), ('records.json', (json.dumps({hex(VA): record}, indent=2)+'\n').encode())]:
        if '--write' in sys.argv:
            (HERE/file).write_bytes(data)
        require((HERE/file).read_bytes() == data, file)
        print(file, sha(data))


if __name__ == '__main__':
    main()
