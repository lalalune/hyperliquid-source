"""Distinguish two indirect quantity arguments through their outgoing calls."""
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import struct
import sys

from elftools.elf.elffile import ELFFile

prior = runpy.run_path('research/work-items/RE-002-access-list-json/verify.py')
controls, Objects, inspect, digest, frames, read, slots, SHA = (
    prior[k] for k in 'controls Objects inspect digest frames read slots SHA'.split())
HERE = Path(__file__).resolve().parent
SCALAR, REWARD = 0x258ff40, 0x25b4b40
OPT, VEC = 0x2967920, 0x2666ed0
MODES = ('actual', 'full', 'jem', 'low', 'plain')


def callers():
    sites = []
    for site, dest, data, literal in (
            (0x299df87, SCALAR, 0x601d5f, b'blockNumber'),
            (0x299dfae, SCALAR, 0x451910, b'transactionIndex'),
            (0x2338954, REWARD, 0x5eac40, b'reward')):
        start = max(a for a in frames if a <= site)
        assert frames[start]['end'] >= site + 5
        lea = site - (12 if dest == REWARD else 20)
        raw = read(lea, site+5-lea, '.text')
        branch = b'\xe9' if dest == REWARD else b'\xe8'
        assert raw[-5:] == branch + struct.pack('<i', dest-site-5)
        assert raw[-10:-5] == b'\xba' + struct.pack('<I', len(literal))
        assert raw[:7] == b'\x48\x8d\x35' + struct.pack('<i', data-lea-7)
        assert read(data, len(literal)) == literal
        sites.append(dict(parent=start, site=site, destination=dest, literal=literal.decode(),
                          address=data, instructions=raw.hex()))
    for site, dest in ((0x2666f23, 0x23523d0), (0x2666f2e, 0x2586680)):
        assert site+5 <= frames[VEC]['end'] and dest in frames
        op = read(site, 5, '.text')
        assert op == b'\xe8' + struct.pack('<i', dest-site-5)
        sites.append(dict(parent=VEC, site=site, destination=dest, instructions=op.hex()))
    return sites


def extract(tag, mode):
    folder = Path('work/quantity-115', tag, mode)
    objects = Objects(folder)
    with ExitStack() as stack:
        funcs = {}
        for path in sorted(folder.glob('*.rcgu.o')):
            if path.read_bytes()[:4] == b"BC\xc0\xde":  # library IR before ThinLTO
                continue
            obj = ELFFile(stack.enter_context(path.open('rb')))
            for sym in obj.get_section_by_name('.symtab').iter_symbols():
                if sym['st_info']['type'] == 'STT_FUNC' and sym['st_size']:
                    funcs.setdefault(sym.name, []).append((obj, sym))

        opt, = [n for n in funcs if 'quantity3opt9serialize' in n]
        vec, = [n for n in funcs if 'quantity16u128_vec_vec_opt9serialize' in n]
        def incoming(callee):
            return sorted(n for n in funcs if 'serialize_entry' in n and any(
                k == 'symbol' and val.removeprefix('.text.') == callee
                for _, (k, val) in objects.operands(n)))

        first, second = incoming(opt)
        reward, = incoming(vec)
        escaped, = [n for n in funcs if 'format_escaped_str' in n]
        names = [(first, SCALAR), (reward, REWARD), (second, SCALAR),
                 (opt, OPT), (vec, VEC), (escaped, 0x25bf160)]
        result = []
        for name, a in names:
            pair, = funcs[name]
            body, row = inspect(*pair, a)
            row['variant'] = mode
            if row.get('relocation_qualified'):
                controls(body, row)
            if a in (SCALAR, REWARD):
                if mode == 'plain':
                    assert len(body) == 142 and row['extent_mismatch']
                else:
                    assert row['relocation_qualified'] and body[114:117] == bytes.fromhex('488b3b')
                    assert row['frame']['lsda'] is None
                    refs = {f['offset']: f for f in row['relocations']}
                    assert len(refs) == 10
                    for f, (r, (kind, value)) in zip(row['relocations'], objects.operands(name), strict=True):
                        assert all(f[k] == v for k, v in r.items() if k != 'width')
                        dest = int(f['destination'], 16)
                        if kind == 'bytes':
                            buf = bytes.fromhex(value)
                            assert read(dest, len(buf)) == buf
                            f['data_hex'] = value
                        elif kind == 'location':
                            length, line, col = struct.unpack('<QII', read(dest+8, 16))
                            assert read(slots[dest], length).endswith(b'z_vendor/serde_json/src/ser.rs')
                            assert value[0].endswith('/src/ser.rs') and value[1:] == [line, col] == [641, 42]
                            f['location'] = value
                        else:
                            assert kind == 'symbol'
                    tail, symbol = (OPT, opt) if a == SCALAR else (VEC, vec)
                    assert refs[130]['destination'] == hex(tail)
                    assert refs[130]['symbol'].removeprefix('.text.') == symbol
                    assert refs[80]['destination'] == '0x25bf160'
                    assert refs[80]['symbol'].removeprefix('.text.') == escaped
                    assert refs[56]['destination'] == refs[105]['destination'] == '0x22f2f70'
                    assert refs[148]['relative'] == '0x5c54780' and refs[173]['relative'] == '0x1680e60'
                    assert refs[162]['location'][1:] == [641, 42]
            result.append((body, row))
        if mode == 'actual':
            assert all(row['relocation_qualified'] for _, row in result)
            nested = result[4][1]
            assert nested['lsda']
            fields = {f['offset']: f for f in nested['relocations']}
            assert {pos: int(f['destination'], 16) for pos, f in fields.items()} == {
                26: 0x459f48, 39: 0x22f2f70, 84: 0x23523d0, 95: 0x2586680,
                124: 0x64df4a0, 203: 0x64df4a0, 242: 0x64e13c8,
                255: 0x26a8750, 263: 0x63f0a50}
            assert read(0x459f48, 4) == b'null'
            assert fields[242]['relative'] == '0x5c54780'
            for pos in (124, 203):
                assert fields[pos]['relative'] == '0x635de30'
                assert fields[pos]['symbol'] == '_rjem_sdallocx'
            assert fields[263]['symbol'] == '_Unwind_Resume'
        if mode in ('actual', 'full'):
            assert result[0][0] == result[1][0] == result[2][0]
            old = Path('research/work-items/RE-002-i3929-harness-same-extent-wave3/bodies.bin')
            previous = old.read_bytes()[30297:30474]
            assert digest(previous) == '70714e6a8bb6e3f7d0532187bca01c7a0aaafd88072fee56c4807ef82e4b3440'
            for body, row in result[:2]:
                assert [i for i in range(177) if previous[i] != body[i]] == [115, 116]
                comparison = prior['compare'](previous, read(row['start'], 177), row['relocations'])
                assert not comparison['relocation_qualified']
                assert comparison['equal_non_relocation_bytes'] == 135
            assert result[3][1]['relocation_qualified'] and result[5][1]['relocation_qualified']
        return result

def main():
    assert len(sys.argv) in (3, 4) and sys.argv[1] != sys.argv[2]
    data, rows = bytearray(), []
    for mode in MODES:
        first, second = [extract(tag, mode) for tag in sys.argv[1:3]]
        assert first == second
        for body, row in first:
            rows.append(dict(row, source_offset=len(data)))
            data.extend(body)
            print(mode, hex(row['start']), len(body), row['end']-row['start'],
                  row.get('raw_equal_bytes'), row.get('equal_non_relocation_bytes'),
                  row.get('relocation_qualified'), flush=True)
    doc = dict(target_sha256=SHA, bodies_sha256=digest(data), callers=callers(), records=rows)
    for name, raw in [('bodies.bin', data), ('records.json', (json.dumps(doc, indent=1)+'\n').encode())]:
        if sys.argv[3:] == ['--write']:
            (HERE/name).write_bytes(raw)
        else:
            assert not sys.argv[3:] and (HERE/name).read_bytes() == raw


if __name__ == '__main__':
    main()
