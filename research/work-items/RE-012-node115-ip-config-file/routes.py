"""RE-012. Trace both JSON loads and the staged default write for the IP limiter."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-012-node115-registry-keys'))
from replay import SHA256, Units, compare, displacement, image, require, row, stable, summarize

prev = HERE.parent / 'RE-012-node115-rate-config'
spec = importlib.util.spec_from_file_location('ipconfig', prev / 'replay.py')
ipconfig = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ipconfig)

FIELD = b'bucket_limit_mult_threshold'
CALLS = {
    0x1500c10: (0x47735fc, 0x50dd15c), 0x1500d20: (0x4773612, 0x50dd172),
    0x5c9c810: (0x1500d3d, 0x1500db2, 0x15027e4, 0x1502dcf),
    0x5c84210: (0x1502837,), 0x1628f50: (0x1502866,),
    0x477ad40: (0x4779905,), 0x526d450: (0x5258005,), 0x4773a90: (0x477379e,),
    0x50dd4f0: (0x50dd2fe,), 0x50dd610: (0x50dd374,),
    0x15020f0: (0x4773dcc,), 0x15024a0: (0x4773de6,),
    0x1501360: (0x15024cf,), 0x1629690: (0x1501415,), 0x1502f90: (0x150252e,),
    0x5ca5110: (0x150255d,), 0x15026e0: (0x1502575,), 0x1502da0: (0x150264b,),
    0x1500a60: (0x1502178, 0x1502603, 0x15030d9, 0x15031dc),
    0x5c8f4c0: (0x150219a, 0x1502625, 0x15030ff, 0x15031fe),
    0x1535fd0: (0x1502e91,), 0x5c87d50: (0x57d349e, 0x1500e20),
}
REFS = {
    0x478429a: 0x64e0918, 0x1502fcf: 0x64e0918, 0x47842cc: 0x453aa0,
    0x47842bd: 0x4782240, 0x47842db: 0x47735c0, 0x15024e6: 0x44b7f0,
    0x1502fb4: 0x465a0e, 0x1503022: 0x440e47, 0x150312d: 0x438859,
    0x1502722: 0x43caba, 0x1502e07: 0x465a0c, 0x50dd19a: 0x446b15,
    0x477b7be: 0x4325c4, 0x477babf: 0x43351a, 0x477b779: 0x6496da0,
    0x526d8e4: 0x4325c4, 0x526d95a: 0x43351a, 0x526d88c: 0x64a4178,
    0x57d3469: 0x64f01c0, 0x57d347f: 0x64f01d8, 0x1500ded: 0x64f01c0,
}
LITERALS = {
    0x453aa0: struct.pack('<QQ', 1, 0), 0x44b7f0: b'\x1cfu_write_string_to_file_tmp/\xc0\0',
    0x465a0e: b'tmp', 0x440e47: b'\xc0\x01/\xc0\x01/\xc0\0', 0x438859: b'\x05/tmp/\xc0\0',
    0x43caba: b'\x14write_bytes_to_file \xc0\x02, \xc0\x02: \xc0\0', 0x465a0c: b'mv',
    0x446b15: b'\x0emissing file: \xc0\0', 0x4325c4: b'\x0fmissing field `\xc0\x01`\0',
    0x43351a: b'\x11duplicate field `\xc0\x01`\0', 0x920413: FIELD,
    0x43aa89: b'\x10read_to_string: \xc0\x02: \xc0\0',
    0x434554: b'\x16serde_json::from_str: \xc0\x02: \xc0\0',
}


def target(im):
    prior = ipconfig.evidence(im)
    rel = im.relative()
    calls, refs, bodies = [], [], []
    for dest, sites in CALLS.items():
        for pc in sites:
            op = im.read(pc, 6)
            if op[0] == 0xe8:
                op = op[:5]
                operand = displacement(pc, op, 1)
                actual = operand
            else:
                require(op[:2] == b'\xff\x15', f'call {pc:#x}')
                operand = displacement(pc, op, 2)
                actual = rel[operand]
            require(actual == dest, f'destination {pc:#x}')
            calls.append(dict(site=pc, caller=im.fde(pc), code=op.hex(), operand=operand,
                              target=im.exact_fde(dest)))
    for pc, address in REFS.items():
        op = im.read(pc, 7)
        require(op[1] in (0x8d, 0x8b) and displacement(pc, op, 3) == address, f'reference {pc:#x}')
        refs.append(dict(site=pc, code=op.hex(), address=address))
    for address, data in LITERALS.items():
        require(im.read(address, len(data)) == data, f'literal {address:#x}')
    require(rel[0x64e0918] == 0x64f06c0 and im.read(0x47842b1, 4) == bytes.fromhex('4883c318')
            and im.read(0x1502fe2, 4) == bytes.fromhex('4983c618'), 'same directory receiver')
    require(im.read(0x150284b, 4) == bytes.fromhex('48c1e820') and
            im.read(0x1502881, 7) == bytes.fromhex('c7430c00000000'), 'whole u32 seconds')
    require(rel[0x64f01c0] == 0x1568de0 and im.read(0x64f01d8, 4) == b'\3\0\0\0' and
            displacement(0x57d344f, im.read(0x57d344f, 6), 2) == 0x64f01d8,
            'post-commit cache')
    for pair, first, second, length, array, obj in [
            (0x6496da0, 0x477aef3, 0x477af00, 0x477aee7, 0x477adb9, 0x477adc2),
            (0x64a4178, 0x526d69c, 0x526d6a9, 0x526d690, 0x526d4c2, 0x526d4cb)]:
        require(im.read(rel[pair], 33) == b'struct AlertConfig with 1 element'
                and im.read(pair+8, 8) == struct.pack('<Q', 33), 'sequence length')
        require(im.read(array+2, 1) == b'[' and im.read(obj+2, 1) == b'{', 'JSON entry tags')
        require(im.read(length, 6) == bytes.fromhex('48837c24181b'), 'key length')
        for pc, offset in [(first, 0), (second, 11)]:
            ins = im.read(pc, 8)
            address = displacement(pc, ins, 4)
            require(ins[:3] == b'\x66\x0f\x74' and im.read(address, 16) == FIELD[offset:offset+16],
                    'overlapping field comparisons')
            refs.append(dict(site=pc, code=ins.hex(), address=address, index=offset))
    for start in (0x4784130, 0x477dea0, 0x57d32a0, 0x47735e0, 0x50dd140, 0x477ad40, 0x526d450,
                  0x4773b90, 0x4783f20, 0x1500d20, 0x15027d0, 0x15024a0, 0x1502f90, 0x1502da0,
                  0x1500c10, 0x1501360, 0x15026e0):
        _, end = im.exact_fde(start)
        bodies.append(dict(start=start, end=end, bytes=im.read(start, end-start).hex()))
    return dict(prior_calls=prior['calls'], calls=calls, refs=refs, bodies=bodies,
                literals=[dict(address=a, bytes=b.hex()) for a, b in LITERALS.items()])


GOT = {
    0x64df4b0: ('ErrorNtNt', 0x5ca84b0), 0x64e01a8: ('serde_json..error..Error', 0x5c54b60),
    0x64df4c0: ('panic_in_cleanup', 0x1680cab), 0x64df720: ('Formatter3pad', 0x167fa70),
    0x64df4a0: ('_rjem_sdallocx', 0x635de30), 0x64df6e8: ('format_inner', 0x141e3a0),
    0x64e00b8: ('Backtrace7capture', 0x5c8afb0),
}
DIRECT = {
    0x4fcd700: 'StringNt', 0x5101070: '10format_err', 0x50f0580: 'std..io..error..Error',
    0x50f06e0: 'serde_json..error..Error', 0x4ece230: '3msg', 0x4ece1f0: '3msg',
    0x4ece2a0: '9construct', 0x4ece530: '9construct',
}


def bind(im, units, functions, pc, obj, target, field):
    off, k, add, sym = field
    address = displacement(pc, target, off)
    name = stable(sym[0])
    require(add == -4, 'field base')
    out = dict(offset=off, symbol=name, address=address)
    if address in GOT:
        tag, dest = GOT[address]
        require(k == 9 and tag in name and im.relative()[address] == dest, f'GOT {name}')
        out['destination'] = im.exact_fde(dest)
    elif address in DIRECT:
        require(k == (2 if address == 0x4fcd700 else 4) and DIRECT[address] in name, 'local edge')
        if address in functions:
            require(units.func(obj, sym) == functions[address], 'unrelated specialization')
        out['destination'] = im.exact_fde(address)
    elif address == 0x63f0a50:
        stub = im.read(address, 6)
        require(k == 4 and stub[:2] == b'\xff\x25', 'PLT')
        slot = displacement(address, stub, 2)
        require(im.imports[slot] == name == '_Unwind_Resume', 'unwind')
        out['slot'] = slot
    else:
        require(k == 2 and address in (0x43aa89, 0x434554), 'unexpected literal')
        owner, sec, offset = units.data(obj, sym)
        require(owner.data[sec][offset:offset+len(LITERALS[address])] == LITERALS[address], 'diagnostic format')
        out['bytes'] = LITERALS[address].hex()
    return out


def run(directory):
    im, u = image(), Units(directory, 'ip-config-file')
    report = dict(target_sha256=SHA256, native=target(im), records=[], unmatched=[])

    def root(fragment):
        n, = (n for n in u.all if fragment in n and not n.startswith('.'))
        (obj, sec, off, size, kind), = u.all[n]
        require(kind == 2 and off == 0 and size == len(obj.data[sec]), 'root extent')
        return obj, n, sec, obj.data[sec]

    opening, refresh = root('4file34open'), root('47reload_if_changed')
    read = u.child(refresh, 136, '11read_config')
    writer = u.child(opening, 1063, '12write_config')
    modified = u.child(opening, 178, '13modified_time')
    require(read == u.child(opening, 212, '11read_config') and
            modified == u.child(refresh, 62, '13modified_time'), 'shared read and metadata')
    require(u.child(opening, 155, '7is_file') == u.child(read, 102, '7is_file'), 'regular file')
    ensure = u.child(opening, 1021, '11ensure_dirs')
    for off in (425, 517, 636):
        require(ensure == u.child(writer, off, '11ensure_dirs'), 'both staging paths and destination')
    cache = [(o, k, a) for o, k, a, sym in refresh[0].rela(refresh[2]) if '9ARGUMENTS' in sym[0]]
    require(cache == [(273, 2, 20), (321, 2, -4), (340, 2, 20)], 'argument cache')
    report['cache'] = cache
    io, decode = u.child(read, 158, '11read_config'), u.child(read, 225, '11read_config')
    fmt = u.child(io, 62, '10format_err')
    functions = {
        0x50dd4f0: io, 0x50dd610: decode, 0x4fcd700: u.child(io, 18, 'Display'),
        0x5101070: fmt, 0x50f06e0: u.child(decode, 180, 'serde_json..error..Error'),
        0x50f0580: u.child(io, 75, 'std..io..error..Error'),
        0x4ece230: u.child(fmt, 34, '3msg'), 0x4ece1f0: u.child(fmt, 54, '3msg'),
    }
    raw, offset, tested, redirected = [], 0, 0, 0
    for pc, fn in functions.items():
        obj, _, sec, code = fn
        info = row(im, u, pc, fn, offset)
        require(info['comparison'] and info['comparison']['relocation_qualified'], f'body {pc:#x}')
        target_bytes = bytes.fromhex(info['target'])
        rel = list(obj.rela(sec))
        info['bindings'] = [bind(im, u, functions, pc, obj, target_bytes, r) for r in rel]
        report['records'].append(info)
        raw.append(code.hex()+'\n')
        offset += len(code)
        fields = {i for o, *_ in rel for i in range(o, o+4)}
        for i in range(len(code)):
            if i in fields:
                continue
            bad = bytearray(target_bytes)
            bad[i] ^= 1
            require(not compare(code, bad, info['relocations'])['relocation_qualified'], 'opcode')
            tested += 1
        for r in rel:
            bad = bytearray(target_bytes)
            bad[r[0]] ^= 1
            require(compare(code, bad, info['relocations'])['relocation_qualified'], 'mask')
            try:
                bind(im, u, functions, pc, obj, bad, r)
            except ValueError:
                redirected += 1
            else:
                raise ValueError('redirected operand')
    report['summary'] = summarize([r['comparison'] for r in report['records']])
    report['controls'] = dict(unmasked=tested, redirected=redirected)
    de = u.child(read, 203, 'from_trait')
    for pc, fn in [(0x15027d0, modified), (0x1500d20, u.child(read, 102, '7is_file')),
                   (0x15020f0, ensure), (0x50dd140, read), (0x15024a0, writer),
                   (0x5257fc0, de), (0x526d450, u.child(de, 62, 'deserialize_struct')),
                   (0x4773a90, io), (0x15026e0, u.child(writer, 618, '12write_config')),
                   (0x477dea0, opening), (0x57d32a0, refresh)]:
        info = row(im, u, pc, fn, offset)
        if pc == 0x15027d0:
            require(info['comparison']['relocation_qualified'], 'shared time helper')
            report['shared_time'] = info
        else:
            require(info['comparison'] is None or not info['comparison']['relocation_qualified'],
                    'revisit negative')
            report['unmatched'].append(info)
        raw.append(fn[3].hex()+'\n')
        offset += len(fn[3])
    return report, ''.join(raw)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    result, raw = run(args.directory)
    for name, contents in [('records.json', json.dumps(result, indent=2, sort_keys=True)+'\n'), ('rebuilt.hex', raw)]:
        if args.write:
            (HERE / name).write_text(contents)
        else:
            require(contents == (HERE / name).read_text(), name + ' differs')
    print(SHA256, result['summary'], result['controls'])
    print(len(result['native']['calls']), 'additional native calls')
    for r in result['records'] + [result['shared_time']] + result['unmatched']:
        print(hex(r['start']), r['end'] - r['start'], r['source_size'],
              r['comparison']['raw_equal_bytes'] if r['comparison'] else 'extent mismatch')
