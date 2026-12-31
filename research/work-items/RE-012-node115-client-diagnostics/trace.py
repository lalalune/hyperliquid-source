"""RE-012. Match the two #115 disconnected-client diagnostics to their limited writers."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-012-node115-registry-keys'))
from replay import SHA256, Units, compare, displacement, image, require, row, stable, summarize

WRITE, DISPLAY, DEBUG, STRING = 0x5ab2e60, 0x582a220, 0x5829ea0, 0x4f0d8d0
TABLE = 0x64b0ec0
METHODS = (0x14cd3b0, 0x57d66c0, 0x57d6880)
DATA = {0x93c582: b'TcpClient not connected', 0x4492a0: b'\xc0\x10 @@ [self.desc: \xc0\x01]\0',
        0x43b857: b'\xc0\0', 0x9365e2: b'[...]'}
GOT = {0x64df6e8: ('format_inner', 0x141e3a0), 0x64e0120: ('9Arguments', 0x1688720),
       0x64df6f0: ('3fmt5write', 0x1680500), 0x64df700: ('5Debug3fmt', 0x1689750)}
FIELDS = {
    WRITE: {62: 0x93c582, 116: DISPLAY, 141: DEBUG, 153: 0x4492a0, 172: 0x64df6e8, 185: 0x4ece230},
    DISPLAY: {26: 0x64e0120, 38: TABLE, 45: 0x43b857, 61: 0x64df6f0, 103: 0x9365e2},
    DEBUG: {26: STRING, 38: TABLE, 45: 0x43b857, 61: 0x64df6f0, 103: 0x9365e2},
    STRING: {16: 0x64df700}, METHODS[0]: {}, METHODS[1]: {}, METHODS[2]: {9: TABLE, 15: 0x64df6f0},
}


def callers(im):
    spans = []
    for pc, end in [(0x5ab2eee, 0x5ab3007), (0x59f808f, 0x59f8151)]:
        code = im.read(pc, 186)
        require(code[:5] == bytes.fromhex('8338020f85') and displacement(pc, code, 5) == end,
                'branch on missing stream')
        require(code[24:28] == b'\x48\xc7\x84\x24' and code[32:42] == bytes.fromhex('2f000000480598000000'),
                '23-byte Arguments literal and description offset')
        for off, dest in zip((12, 69, 100, 115, 137, 182), FIELDS[WRITE].values(), strict=True):
            require(displacement(pc, code, off) == dest, f'caller reference {pc+off:#x}')
        require(code[135:137] == b'\xff\x15' and code[181] == 0xe8, 'format and message calls')
        spans.append(dict(start=pc, caller=im.fde(pc), connected=end, code=code.hex()))
    return spans


def run(directory):
    im, units = image(), Units(directory, 'deadlines')
    name, = (n for n in units.all if 'Client5write28' in n and not n.startswith('.'))
    (owner, section, start, size, kind), = units.all[name]
    require(kind == 2 and start == 0 and len(owner.data[section]) == size, 'complete write poll')
    write = owner, name, section, owner.data[section]
    require(write[3][50:55] == bytes.fromhex('8338020f85')
            and write[3][82:92] == bytes.fromhex('2f000000480598000000'), 'source layout')
    debug = units.child(write, 141, 'LimitedDisplay')
    functions = {WRITE: write, DISPLAY: units.child(write, 116, 'LimitedDisplay'),
                 DEBUG: debug, STRING: units.child(debug, 26, 'Debug')}
    rel = im.relative()
    header = struct.pack('<QQQ', 0, 16, 8)
    require(im.read(TABLE, 24) == header, 'writer layout')
    report = dict(target_sha256=SHA256, callers=callers(im), writer_header=header.hex(),
                  methods=METHODS, records=[])
    chunks, pos, mutations, redirected = [], 0, 0, 0
    for pc, expected in FIELDS.items():
        fn = functions[pc]
        obj, _, sec, code = fn
        info = row(im, units, pc, fn, pos)
        info['bindings'] = []
        original = bytes.fromhex(info['target'])
        report['records'].append(info)
        chunks.append(code.hex() + '\n')
        pos += len(code)
        refs = {o: (k, a, s) for o, k, a, s in obj.rela(sec)}
        if pc == WRITE:
            require(info['comparison'] is None, 'revisit write poll')
        else:
            require(refs.keys() == expected.keys() and info['comparison']['relocation_qualified'],
                    f'writer {pc:#x}')
            for i in range(len(code)):
                bad = bytearray(original)
                bad[i] ^= 1
                qualified = compare(code, bad, info['relocations'])['relocation_qualified']
                masked = any(o <= i < o+4 for o in refs)
                require(qualified == masked, f'mutation {pc+i:#x}')
                if not masked:
                    mutations += 1
        for off, dest in expected.items():
            kind, add, sym = refs[off]
            require(add == -4, 'displacement addend')
            binding = dict(offset=off, symbol=stable(sym[0]), destination=dest)
            if pc != WRITE:
                require(displacement(pc, original, off) == dest, 'operand')
                bad = bytearray(original)
                bad[off] ^= 1
                require(displacement(pc, bad, off) != dest, 'redirected operand')
                redirected += 1
            if dest in GOT:
                fragment, callee = GOT[dest]
                require(kind == 9 and fragment in sym[0] and rel[dest] == callee, 'indirect call')
                binding['target'] = im.exact_fde(callee)
            elif dest == 0x4ece230:
                require(kind == 4 and 'anyhow..Error$GT$3msg' in sym[0], 'error conversion')
                binding['target'] = im.exact_fde(dest)
            elif dest in functions:
                require(kind == 2 and units.func(obj, sym) == functions[dest], 'local adapter')
            else:
                require(kind == 2, 'literal or vtable')
                unit, s, index = units.data(obj, sym)
                data = unit.data[s][index:]
                if dest == TABLE:
                    require(data[:24] == header and index == 0 and len(data) == 48, 'source table')
                    for j, (entry, addr) in enumerate(zip(unit.rela(s), METHODS, strict=True)):
                        at, k, a, method = entry
                        require((at, k, a) == (24+8*j, 1, 0) and rel[dest+at] == addr, 'writer slot')
                        child = units.func(unit, method)
                        require(functions.setdefault(addr, child) == child, 'shared writer')
                else:
                    literal = DATA[dest]
                    require(data[:len(literal)] == literal == im.read(dest, len(literal)), 'literal')
                    binding['literal'] = literal.hex()
            info['bindings'].append(binding)
    report['summary'] = summarize([r['comparison'] for r in report['records'][1:]])
    report['controls'] = dict(unmasked=mutations, redirected=redirected)
    return report, ''.join(chunks)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    report, raw = run(args.directory)
    for name, data in [('records.json', json.dumps(report, indent=2, sort_keys=True)+'\n'), ('rebuilt.hex', raw)]:
        if args.write:
            (HERE / name).write_text(data)
        else:
            require((HERE / name).read_text() == data, name+' differs')
    print(SHA256, report['summary'], report['controls'])
    for r in report['records']:
        print(hex(r['start']), r['end']-r['start'], r['source_size'],
              r['comparison']['raw_equal_bytes'] if r['comparison'] else 'extent mismatch')
