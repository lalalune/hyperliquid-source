"""RE-012 #3927. Follow compiled references from the line counter through the cache."""
import argparse
from collections import Counter
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import census as count

require = count.require
CELL, TABLE, INIT = 0x64f01c0, 0x63fe250, 0x1568de0
# Roles from the argument-selection, build-mode and resume-iterator packets.
GOT = {
    '7args_os': (0x64e1290, 0x5c9a530), '4ArgsNt': (0x64e1298, 0x5caa830),
    '_rjem_sdallocx': (0x64df4a0, 0x635de30), '_rjem_malloc': (0x64df480, 0x6355830),
    '12format_inner': (0x64df6e8, 0x141e3a0), '7memrchr': (0x64e12a0, 0x1681990),
    '12handle_error': (0x64df498, 0x141e264), '16slice_index_fail': (0x64df570, 0x16817e0),
    '5panic': (0x64df730, 0x1680e60), '16slice_error_fail': (0x64df670, 0x16806c0),
    '16panic_in_cleanup': (0x64df4c0, 0x1680cab), '9Formatter3pad': (0x64df720, 0x167fa70),
    '14WHITESPACE_MAP': (0x64dfc30, 0x479266), '13unwrap_failed': (0x64df830, 0x1680c10),
    '14panic_poisoned': (0x64dffd0, 0x5c9d1a0),
}
HELPERS = {'12trim_matches': 0x150caf0, '13simd_contains': 0x156b230,
           '8OsString': 0x153e560, '3fmtRe': 0x15ebba0, '6StringNtNt': 0x155c6e0}


class Objects:
    """Resolve global, local and section references without linking the executable."""
    def __init__(self, folder):
        self.defs = {}
        self.owners = {}
        for path in sorted([*folder.glob('probe.probe.*.o'), *folder.glob('probe.core-*.o')]):
            elf = ELFFile(BytesIO(path.read_bytes()))
            for s in elf.get_section_by_name('.symtab').iter_symbols():
                n = s['st_shndx']
                if isinstance(n, int):
                    if s.name:
                        self.defs.setdefault(s.name, []).append((elf, s))
                    if s['st_info']['type'] == 'STT_FUNC':
                        self.owners[elf, n] = s

    def lookup(self, name):
        pair, = self.defs[name]
        return pair

    def refs(self, elf, n):
        tab = elf.get_section_by_name('.symtab')
        section = elf.get_section(n)
        rel = elf.get_section_by_name('.rela' + section.name)
        if not rel:
            return
        require(rel['sh_info'] == n, 'relocated section')
        for r in rel.iter_relocations():
            s = tab.get_symbol(r['r_info_sym'])
            owner = elf
            if s['st_shndx'] == 'SHN_UNDEF' and s.name in self.defs:
                owner, s = self.lookup(s.name)
            idx = s['st_shndx']
            if (owner, idx) in self.owners:
                require(s['st_value'] == 0, 'interior function')
                s = self.owners[owner, idx]
            name = s.name or owner.get_section(idx).name
            field = dict(offset=r['r_offset'], kind=r['r_info_type'], addend=r['r_addend'], symbol=name)
            yield field, owner, s

    def data(self, elf, s, length=None):
        sec = elf.get_section(s['st_shndx'])
        pos = s['st_value']
        length = length or s['st_size'] or sec.data_size
        blob = sec.data()[pos:pos+length]
        require(len(blob) == length, 'data range')
        return blob

    def location(self, elf, s):
        raw = self.data(elf, s)
        zero, size, line, column = struct.unpack('<QQII', raw)
        (r, owner, path), = self.refs(elf, s['st_shndx'])
        require((zero, r['offset'], r['kind']) == (0, 0, 1) and r['addend'] >= 0, 'Location link')
        return [self.data(owner, path, size + r['addend'])[r['addend']:].decode(), line, column]

    def function(self, name):
        elf, sym = self.lookup(name)
        n = sym['st_shndx']
        data = self.data(elf, sym)
        require(sym['st_value'] == 0 and sym['st_size'] == elf.get_section(n).data_size
                and sym['st_info']['type'] == 'STT_FUNC', 'function bounds')
        eh = elf.get_section_index('.eh_frame')
        lsda = elf.get_section_index('.gcc_except_table.' + name)
        links = {}
        for r, owner, s in self.refs(elf, eh):
            idx = s['st_shndx']
            if owner is elf and idx in (n, lsda):
                require(r['kind'] == 2 and r['addend'] == 0 and idx not in links, 'CFI relocation')
                links[idx] = r['offset']
        pos = links[n] - 8
        fde = count.rep.record(elf.get_section(eh).data(), pos)
        require(int.from_bytes(fde[12:16], 'little') == len(data), 'object FDE extent')
        result = dict(symbol=name, body=data.hex(), fde=fde.hex())
        if lsda is not None:
            require(links[lsda] == pos + 17, 'LSDA link')
            result['lsda'] = elf.get_section(lsda).data().hex()
        return result, list(self.refs(elf, n))


def native_location(image, addr):
    _, size, line, col = struct.unpack('<QQII', image.read(addr, 24))
    return [image.read(image.relative[addr], size).decode(), line, col]


def place(row, code, va):
    source = bytearray.fromhex(row['body'])
    require(len(source) == len(code), 'extent mismatch')
    for r in row['fields']:
        at = r['offset']
        require(source[at:at+4] == bytes(4) and r['addend'] == -4, 'placeholder')
        struct.pack_into('<i', source, at, r['dest'] - 4 - (va + at))
    require(bytes(source) == code, 'placement')


def compare(folder, image, frames, profile):
    build = count.extract(folder)
    old = json.loads((HERE.parent/'census.json').read_bytes())
    require(build['count']['body'] == old['records'][0]['source']['body'], 'count body drift')
    flow = count.check_flow(build, image.read(count.VA, 1083), image)
    if profile == 'imported':
        # This profile regresses read_output. Reject it for wrapper credit.
        candidate = bytes.fromhex(build['output']['body'])
        target = image.read(count.output.VA, 737, '.text')
        require(len(candidate) == 734 and image.fdes[count.output.VA] == count.output.VA + len(target)
                and target[0x249:0x24e].hex() == '4d85ff7425'
                and candidate[0x249:0x24b].hex() == '7425', 'output control')
        joined, _ = count.join.place(build['join'])
        require(joined == image.read(count.join.VA, 469, '.text'), 'join regression')
    else:
        count.verify_wrappers(build, image, join_padding=4)
    objects = Objects(folder)
    fields = build['count']['relocations']
    cell, table, location = [objects.lookup(fields[i]['symbol']) for i in (13, 15, 16)]
    require(all(fields[i]['symbol'] == cell[1].name for i in (0, 13, 14)), 'shared cell')
    require(objects.location(*location) == native_location(image, 0x63fe278), 'Once location')
    functions = {}
    links = {}
    for (elf, sym), va, layout, slots in [
        (cell, CELL, struct.pack('<4Q', 0, 0, 0, 3), {0: (INIT, '9ARGUMENTS0')}),
        (table, TABLE, struct.pack('<5Q', 0, 8, 8, 0, 0),
         {24: (0x1568980, '_RNSN'), 32: (0x155fd80, '_RNCI')})]:
        require(objects.data(elf, sym) == layout == image.read(va, len(layout)), 'static layout')
        refs = list(objects.refs(elf, sym['st_shndx']))
        require(len(refs) == len(slots), 'slot count')
        for r, _, item in refs:
            target, marker = slots.pop(r['offset'])
            require((r['kind'], r['addend']) == (1, 0) and marker in item.name
                    and image.relative[va+r['offset']] == target, 'slot binding')
            functions[target] = item.name
            links[hex(va+r['offset'])] = dict(r, dest=target)
    rows = {}
    for va in [INIT, 0x1568980, 0x155fd80, *HELPERS.values()]:
        row, rels = objects.function(functions[va])
        frame = frames[va]
        end = frame['end']
        native = image.read(va, end-va, '.text')
        fde = count.rep.record(image.read(frame['fde'], 128), 0)
        row.update(frame=frame, native=native.hex(), native_fde=fde.hex(), fields=[])
        for r, owner, ref in rels:
            name = r['symbol']
            if r['kind'] == 9:
                if name == 'memcpy':
                    dest = 0x64df508
                    require(image.imports[dest] == 'memcpy', 'copy import')
                else:
                    dest, expected = next(value for key, value in GOT.items() if key in name)
                    require(image.relative[dest] == expected, 'GOT binding')
            elif name == '_Unwind_Resume':
                require(r['kind'] == 4, 'PLT reference')
                dest = 0x63f0a50
            elif ref['st_info']['type'] == 'STT_FUNC':
                dest, = [addr for key, addr in HELPERS.items() if key in name]
                require(r['kind'] == (2 if dest in (0x155c6e0, 0x15ebba0) else 4)
                        and functions.setdefault(dest, name) == name, 'helper symbol')
            else:
                require(r['kind'] == 2, 'PC-relative data')
                if owner.get_section(ref['st_shndx']).name.startswith('.data.rel.ro'):
                    loc = objects.location(owner, ref)
                    if loc[0].endswith('build_mode.rs'):
                        dest = {54: 0x63fe3a8, 56: 0x63fe390}[loc[1]]
                        r['location'] = loc
                        r['target_location'] = native_location(image, dest)
                    else:
                        dest, = [a for a in [0x63fe330, 0x6407ac8, 0x6407ae0]
                                 if loc == native_location(image, a)]
                        r['location'] = loc
                else:
                    data = objects.data(owner, ref, 16 if 'LCPI' in name else None)
                    dest = {b'/cham/': 0x4676f2, b'/'*16: 0x451b60, b'm'*16: 0x451b70,
                            b'\xc0\x01 \xc0\0': 0x444a44,
                            b"assertion failed: !arg.ends_with('/')": 0x4676f8}[data]
                    require(data == image.read(dest, len(data)), 'literal')
                    r['data'] = data.hex()
            require(r['addend'] == (-3 if dest == 0x4676f2 else -4), 'RELA addend')
            row['fields'].append(dict(r, dest=dest))
        if va == INIT:
            check_initializer(row, native, image, profile)
        else:
            place(row, native, va)
            obj = bytes.fromhex(row['fde'])
            require(obj[12:] == fde[12:]
                    and frame['lsda'] is None and 'lsda' not in row, 'helper CFI')
            row['raw_equal'] = sum(x == y for x, y in zip(bytes.fromhex(row['body']), native))
        rows[hex(va)] = row
    return dict(target_sha256=count.rep.readers.SHA, build=build, flow=flow, links=links, rows=rows)


def check_initializer(row, native, image, profile):
    source = bytes.fromhex(row['body'])
    length = {'cache': 2448, 'order': 2502, 'imported': 2498}[profile]
    require((len(source), len(native)) == (length, 2364), 'initializer extent')
    operands = {}
    for at, i in count.decode(source).items():
        if 'rip' in i.op_str and i.size == i.disp_offset + 4:
            operands[at+i.disp_offset] = 'rip'
        elif i.mnemonic == 'call' and i.imm_size == 4:
            operands[at+i.imm_offset] = 'direct'
    wanted = Counter()
    for r in row['fields']:
        off = r['offset']
        require(operands.pop(off) == ('direct' if r['kind'] == 4 else 'rip')
                and source[off:off+4] == bytes(4), 'initializer RELA site')
        wanted[r['dest'] + r['addend'] + 4] += 1
    actual = {}
    for at, i in count.decode(native).items():
        if 'rip' in i.op_str:
            actual[hex(INIT + at)] = INIT + at + i.size + i.disp
        elif i.mnemonic == 'call' and i.imm_size == 4:
            actual[hex(INIT + at)] = INIT + i.operands[0].imm
    require(not operands and len(actual) == 54 and wanted == Counter(actual.values()), 'initializer destinations')
    row['native_references'] = actual
    require(row['frame']['lsda'] is not None and 'lsda' in row, 'initializer cleanup')
    lsda = image.read(row['frame']['lsda'], 128)
    require(lsda[:5].hex() == 'ff9b4d0146', 'LSDA header')
    row['native_lsda'] = lsda[:3+lsda[2]].hex()


    row['target_sites'] = sites(native, bytes.fromhex(row['native_lsda']), {
        int(pc, 16)-INIT: dest for pc, dest in actual.items()})
    symbols = {r['offset']: r['dest'] for r in row['fields']}
    row['source_sites'] = sites(source, bytes.fromhex(row['lsda']), {
        pc: symbols[pc+i.size-4] for pc, i in count.decode(source).items()
        if i.mnemonic == 'call' and pc+i.size-4 in symbols})
    check_landings(row, profile)


def check_landings(row, profile):
    args_landing = {'cache': 0, 'order': 0x9a4, 'imported': 0x9a0}[profile]
    for key, landing in [('target_sites', 0x91b), ('source_sites', args_landing)]:
        args, = [s for s in row[key] if s['dest'] == 0x64e1290]
        require(args['landing'] == landing and args['action'] == 0, 'Args cleanup')
        trim = [bool(s['landing']) for s in row[key] if s['dest'] == 0x150caf0]
        require(trim == [key == 'source_sites' and profile != 'imported'] * 2, 'trim landing coverage')


def sites(data, lsda, destinations):
    # These tables encode LPStart=implicit, indirect PC-relative type table,
    # and ULEB128 call sites. Keep an absent range distinct from landing zero.
    require(lsda[:2] == b'\xff\x9b' and lsda[3] == 1 and lsda[4] < 128, 'LSDA format')
    at = 5
    end = at + lsda[4]
    insns = count.decode(data)

    def read():
        nonlocal at
        result = 0
        for shift in range(0, 64, 7):
            require(at < end, 'truncated call site')
            byte = lsda[at]
            at += 1
            result |= (byte & 127) << shift
            if byte < 128:
                return result
        raise ValueError('invalid ULEB128')

    ranges = []
    while at < end:
        lo, size, landing, action = read(), read(), read(), read()
        require(lo + size <= len(data) and landing in insns and
                (not ranges or ranges[-1][1] <= lo), 'call range')
        ranges.append((lo, lo+size, landing, action))
    result = []
    for pc, dest in destinations.items():
        i = insns[pc]
        if i.mnemonic == 'call':
            landing, action = next(((l, a) for lo, hi, l, a in ranges
                                    if lo <= pc+i.size-1 < hi), (None, None))
            result.append(dict(pc=pc, dest=dest, landing=landing, action=action))
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('builds', type=Path, nargs=4, help='cache A B, order A B')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    require(len({b.resolve() for b in args.builds}) == 4, 'four outputs')
    image = count.rep.readers.Image()
    _, records = count.output.pool.counter.eh_frame_records(image.data)
    frames = {}
    for addr in [INIT, 0x155fd80, 0x1568980, *HELPERS.values()]:
        f, = [f for f in records if f['start'] < image.fdes[addr] and addr < f['end']]
        require((f['start'], f['end']) == (addr, image.fdes[addr]), 'unique target FDE')
        frames[addr] = f
    print(count.rep.readers.SHA)
    require(image.read(0x63f0a50, 6).hex() == 'ff2522d70f00', 'resume PLT')
    a, b, c, d = [compare(folder, image, frames, 'order' if i >= 2 else 'cache') for i, folder in enumerate(args.builds)]
    require(a == b and c == d, 'export drift')
    for key, row in c['rows'].items():
        if key != hex(INIT):
            require(row['body'] == a['rows'][key]['body'], 'helper changed')
    a['order'] = c
    print('Both build pairs agree. Line counter unchanged.', a['flow'])
    init = a['rows'][hex(INIT)]
    for change in ['edge', 'addend', 'landing', 'short', 'long']:
        trial = json.loads(json.dumps(init))
        if change == 'edge':
            trial['fields'][0]['dest'] ^= 1
        elif change == 'addend':
            trial['fields'][0]['addend'] += 1
        elif change == 'landing':
            trial['lsda'] = trial['lsda'][:14] + '01' + trial['lsda'][16:]
        elif change == 'short':
            trial['body'] = trial['body'][:-2]
        else:
            trial['body'] += '00'
        try:
            check_initializer(trial, bytes.fromhex(trial['native']), image, 'cache')
        except ValueError:
            continue
        raise ValueError('accepted initializer change ' + change)
    print('Rejected changed Args slot, addend, landing and both adjacent lengths')
    for key, row in a['rows'].items():
        va = int(key, 16)
        native = bytes.fromhex(row['native'])
        if va == INIT:
            print(key, 'extent mismatch 2448 and 2502 vs 2364,', len(row['fields']), 'external fields each')
            print('args_os and trim landing offsets, relative to function start')
            for table in [row['target_sites'], row['source_sites'], c['rows'][key]['source_sites']]:
                print([site for site in table if site['dest'] in (0x64e1290, 0x150caf0)])
            continue
        print(key, row['raw_equal'], 'raw equal,', len(native), 'placed,', len(row['fields']), 'RELA')
        for off in [0, len(native)-1] + [r['offset'] for r in row['fields']]:
            corrupt = bytearray(native)
            corrupt[off] ^= 1
            try:
                place(row, corrupt, va)
            except ValueError:
                continue
            raise ValueError('accepted changed placement')
    print('Rejected first, last and each relocated field mutation per helper')
    export = HERE/'records.json'
    payload = (json.dumps(a, indent=2) + '\n').encode()
    if args.write:
        export.write_bytes(payload)
    require(export.read_bytes() == payload, 'retained records')
    print('records.json', sha256(payload).hexdigest())


if __name__ == '__main__':
    main()
