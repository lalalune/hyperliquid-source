"""Compare the startup count caller and both wrappers in the same ThinLTO build."""
import argparse
import importlib.util
import json
import struct
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
VA, END = 0x1500e50, 0x150128b
WINDOW_PREFIX = 'node115-i3927-startup-count-'


def sibling(name):
    path = HERE.parent / ('RE-012-node115-startup-' + name) / 'census.py'
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


join, output = sibling('join-15b0450'), sibling('output-1536720')
bp, require, rep = output.bp, output.require, output.rep


def extract(directory):
    result = {}
    for path in directory.glob('probe.*.o'):
        if not path.name.startswith(('probe.probe.', 'probe.wrapper.')):
            continue
        with path.open('rb') as stream:
            elf = ELFFile(stream)
            table = elf.get_section_by_name('.symtab')
            for sym in table.iter_symbols():
                sec = sym['st_shndx']
                if not isinstance(sec, int) or sym['st_info']['type'] != 'STT_FUNC':
                    continue
                name = sym.name
                if name.endswith('12file_n_lines'):
                    key = 'count'
                elif name.endswith('11read_output'):
                    key = 'output'
                elif '6Quoter4joinI' in name and '5bytes' not in name and '5shlex' in name:
                    key = 'join'
                else:
                    continue
                code = elf.get_section(sec)
                require(sym['st_value'] == 0 and sym['st_size'] == code.data_size and
                        key not in result, 'STT_FUNC')
                fields = []
                for r in elf.get_section_by_name('.rela' + code.name).iter_relocations():
                    ref = table.get_symbol(r['r_info_sym'])
                    section = ref['st_shndx']
                    symbol = ref.name or elf.get_section(section).name
                    field = dict(offset=r['r_offset'], width=4, addend=r['r_addend'],
                                 kind=r['r_info_type'], symbol=symbol)
                    if isinstance(section, int) and 'anon.' in symbol:
                        data = elf.get_section(section).data()
                        start = ref['st_value']
                        field['data'] = data[start:start + (ref['st_size'] or len(data))].hex()
                    fields.append(field)
                eh = elf.get_section_by_name('.eh_frame').data()
                lsda = elf.get_section_index('.gcc_except_table.' + name)
                ptrs = {}
                for r in elf.get_section_by_name('.rela.eh_frame').iter_relocations():
                    dst = table.get_symbol(r['r_info_sym'])['st_shndx']
                    if dst in (sec, lsda):
                        require(dst not in ptrs and r['r_info_type'] == 2 and
                                r['r_addend'] == 0, 'FDE link')
                        ptrs[dst] = r['r_offset']
                start = ptrs[sec] - 8
                require(ptrs[lsda] == start + 17, 'LSDA link')
                fde = rep.record(eh, start)
                require(int.from_bytes(fde[12:16], 'little') == len(code.data()), 'FDE size')
                result[key] = dict(symbol=name, body=code.data().hex(), relocations=fields,
                                   fde=fde.hex(), lsda=elf.get_section(lsda).data().hex())
    return result


def verify_wrappers(build, image, join_padding=0):
    for key, packet in [('join', join), ('output', output)]:
        src = build[key]
        standalone = json.loads((packet.HERE/'census.json').read_bytes())['records'][0]
        require(src['body'] == standalone['source']['body'], 'independent wrapper body')
        for r in src['relocations']:
            if 'data' in r:
                if key == 'join':
                    require(r['data'] == '20', 'separator')
                else:
                    r['literal'], = [name for name, data in standalone['source']['literals'].items()
                                     if data == r['data']]
        actual, destinations = packet.place(src)
        require(actual == image.read(packet.VA, packet.END - packet.VA, '.text')
                and destinations == standalone['destinations'], 'wrapper placement')
        frame = standalone['frame']
        fde = rep.record(image.read(frame['fde'], 128), 0)
        obj = bytes.fromhex(src['fde'])
        lsda = bytes.fromhex(src['lsda'])
        require(obj[12:17] == fde[12:17] and obj[21:] == fde[21:] + bytes(join_padding if key == 'join' else 0)
                and lsda == image.read(frame['lsda'], len(lsda)), 'wrapper unwind')
        print(key, len(actual), 'placed,', len(destinations), 'RELA,', len(lsda), 'LSDA')


# Expected external operands in source order. The quote error moves past the return.
LINKS = [
    ('9ARGUMENTS', 2, 0x64f01d8), ('anon.', 2, 0x4659f2), ('anon.', 2, 0x4659f4),
    ('6Quoter4join', 4, join.VA), ('11read_output', 9, 0x64e0960),
    ('14WHITESPACE_MAP', 9, 0x64dfc30), ('_rjem_sdallocx', 9, 0x64df4a0),
    ('7Display3fmt', 2, 0x15ebba0), ('anon.', 2, 0x442df6),
    ('10format_err', 4, 0x150d950), ('13ParseIntError', 4, 0x14ccb10),
    ('_rjem_sdallocx', 9, 0x64df4a0), ('10QuoteError', 4, 0x14cca10),
    ('9ARGUMENTS', 2, 0x64f01c0), ('9ARGUMENTS', 2, 0x64f01d8),
    ('anon.', 2, 0x63fe250), ('anon.', 2, 0x63fe278), ('4Once4call', 9, 0x64df9f0),
    ('_rjem_sdallocx', 9, 0x64df4a0), ('_Unwind_Resume', 4, 0x63f0a50),
]


def decode(data):
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    seq = list(decoder.disasm(data, 0))
    require(sum(i.size for i in seq) == len(data), 'partial decode')
    return {i.address: i for i in seq}


def check_flow(build, code, image):
    """Diagnostic instruction correspondence only. Do not emit a patched body."""
    row = build['count']
    data = bytes.fromhex(row['body'])
    a, b = decode(code), decode(data)
    require((len(a), len(b), len(data)) == (276, 277, 1093), 'count dimensions')
    left, right = [[pc for pc, i in seq.items() if i.mnemonic != 'nop'] for seq in (a, b)]
    # The three disjoint stores to Prepared rotate. The quote failure is out of line.
    mapping = {}
    for x, y in [(0xab, 0xb8), (0xb3, 0xab), (0xb8, 0xb0),
                 (0x34e, 0x3c2), (0x353, 0x3c7), (0x356, 0x3ca)]:
        left.remove(x)
        right.remove(y)
        mapping[x] = y
    mapping.update(zip(left, right, strict=True))
    fields = {}
    for r, (name, kind, addr) in zip(row['relocations'], LINKS, strict=True):
        require(name in r['symbol'] and r['kind'] == kind and r['width'] == 4
                and r['addend'] == (20 if addr == 0x64f01d8 else -4), 'operand role')
        if 'data' in r:
            blob = bytes.fromhex(r['data'])
            require(blob == image.read(addr, len(blob)), 'literal or unrelocated data')
        fields[r['offset']] = addr
    for slot, dest in [(3, 'join'), (4, 'output')]:
        require(row['relocations'][slot]['symbol'] == build[dest]['symbol'], 'call symbol')
    branches = 0
    for x, y in mapping.items():
        i, j = a[x], b[y]
        require(i.mnemonic == j.mnemonic, 'opcode')
        if i.group(cs.CS_GRP_JUMP):
            require(mapping[i.operands[0].imm] == j.operands[0].imm, 'branch target')
            branches += 1
        elif y + j.size - 4 in fields:
            addr = fields.pop(y + j.size - 4)
            require(i.bytes[:-4] == j.bytes[:-4] and j.bytes[-4:] == bytes(4)
                    and VA + x + i.size + struct.unpack('<i', i.bytes[-4:])[0] == addr,
                    'external operand')
        else:
            require(i.bytes == j.bytes, 'instruction bytes')
        # Compare fallthrough except inside the straight-line store schedule.
        if x in (0xa6, 0xab, 0xb3, 0xb8) or i.mnemonic in ('jmp', 'ret') or x == 0x436:
            continue
        nx, ny = x + i.size, y + j.size
        while a[nx].mnemonic == 'nop':
            nx += a[nx].size
        while b[ny].mnemonic == 'nop':
            ny += b[ny].size
        require(mapping[nx] == ny, 'fallthrough')
    require(not fields and mapping[0xc0] == 0xc0 and mapping[0xa6] == 0xa6, 'coverage')
    return dict(jumps=branches, non_nops=len(mapping), target_nops=len(a)-len(mapping),
                object_nops=len(b)-len(mapping))


def build_delta(records, bodies_sha, census_sha):
    row, = records
    require(row['start'] == VA and row['end'] == END
            and bodies_sha == bp.digest(bytes.fromhex(row['source']['body'])), 'count hash')
    prefix = HERE.relative_to(Path.cwd()).as_posix()
    binary, report = prefix+'/bodies.bin', prefix+'/census.json'
    window = dict(id=WINDOW_PREFIX+'1500e50', component='foundation', target='node115',
                  label='Startup file line count using the command output wrapper',
                  source_kind='Rust 1.95.0 ThinLTO integrated startup probe',
                  boundary_basis='Complete FDE at the GOT destination and full STT_FUNC',
                  start=VA, end=END, target_body_sha256=row['target_sha256'], evidence=report,
                  comparison_mode='extent-mismatch',
                  source=dict(path=binary, encoding='binary', offset=0, length=1093,
                              body_sha256=bodies_sha))
    return dict(windows=[window], evidence_sha256={binary: bodies_sha, report: census_sha})


def controls(build, code, image, control):
    obj = bytes.fromhex(build['count']['body'])
    for n, candidate in enumerate((obj, control, obj[:-1], obj+b'\0')):
        try:
            bp.compare(candidate, code, [])
        except ValueError:
            continue
        raise ValueError('extent accepted ' + str(n))
    for offset in (0, 0x20, 0x87, 0xb8, 0x3c3, 0x444):
        wrong = bytearray(obj)
        wrong[offset] ^= 1
        try:
            check_flow({**build, 'count': {**build['count'], 'body': wrong.hex()}}, code, image)
        except (ValueError, KeyError):
            continue
        raise ValueError('mutation accepted ' + hex(offset))
    for key in ('join', 'output'):
        try:
            check_flow({**build, key: {**build[key], 'symbol': 'other'}}, code, image)
        except ValueError:
            continue
        raise ValueError('wrong callee accepted')
    print('Rejected four extent comparisons, six mutations and two wrong call symbols')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--builds', nargs=3, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    report, raw = HERE/'census.json', HERE/'bodies.bin'
    if args.builds:
        require(len(set(p.resolve() for p in args.builds)) == 3, 'build directories')
        build, repeat, other = map(extract, args.builds)
        require(build == repeat, 'repeat build')
        print('Two independent integrated exports agree')
        control = other['count']
    else:
        require(not args.write, 'need builds')
        data = json.loads(report.read_bytes())
        build = dict(count=data['records'][0]['source'], **data['wrappers'])
        control = data['control']
    image = rep.readers.Image()
    print(rep.readers.SHA)
    cies, frames = output.pool.counter.eh_frame_records(image.data)
    frame, = [f for f in frames if f['start'] < END and f['end'] > VA]
    require((frame['start'], frame['end'], frame['fde'], frame['lsda']) ==
            (VA, END, 0x104aee8, 0x175b68), 'extent')
    require(image.fdes[0x595b520] == 0x595bc3a and not output.direct_calls(image.data, VA)
            and image.read(0x595bb9c, 6) == b'\xff\x15'+struct.pack('<i', 0x64e0958-0x595bba2),
            'caller')
    slots = {0x64e0958: VA, 0x64e0960: output.VA, 0x64dfc30: 0x479266,
             0x64df4a0: 0x635de30, 0x64df9f0: 0x5c87d50, 0x64f01c0: 0x1568de0,
             0x63fe268: 0x1568980, 0x63fe270: 0x155fd80, 0x63fe278: 0x44e31f}
    require(all(image.relative[k] == v for k, v in slots.items()), 'relative links')
    verify_wrappers(build, image)
    code = image.read(VA, END-VA, '.text')
    src = build['count']
    obj = bytes.fromhex(src['body'])
    fde = rep.record(image.read(frame['fde'], 128), 0)
    lsda = image.read(frame['lsda'], 32)
    require(fde[21:] == bytes.fromhex(src['fde'])[21:] and
            lsda.hex() == 'ffff011c00bb060000bb06119d0800cc063b00008707089d08008f07ac010000'
            and src['lsda'] == 'ffff011100bb060000bb0654a708008f07b6010000000000', 'unwind')
    summary = check_flow(build, code, image)
    print('0x1500e50 extent mismatch', len(code), 'target', len(obj), 'object', summary)
    require(len(bytes.fromhex(control['body'])) == 1077, 'temporary array control')
    controls(build, code, image, bytes.fromhex(control['body']))
    row = dict(start=VA, end=END, frame=frame, target_fde=fde.hex(), target_lsda=lsda.hex(),
               target_sha256=bp.digest(code), source=src, object_sha256=bp.digest(obj),
               slots=list(slots.items()), diagnostic=summary)
    wrappers = {k: build[k] for k in ('join', 'output')}
    payload = (json.dumps(dict(target_sha256=rep.readers.SHA, records=[row], wrappers=wrappers,
                               control=control), indent=2, sort_keys=True)+'\n').encode()
    if args.write:
        report.write_bytes(payload)
        raw.write_bytes(obj)
    require(raw.read_bytes() == obj and report.read_bytes() == payload, 'retained export')


if __name__ == '__main__':
    main()
