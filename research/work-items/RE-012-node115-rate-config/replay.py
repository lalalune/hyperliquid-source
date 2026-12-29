"""#115 IP multiplier initialization, reload and consumer edges, static only."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-012-node115-tcp-stream-polls'))
from verify import (SHA256, Object, compare, displacement, load_image, require,
                    select, sha, stable, summarize)

DIRECT = {
    0x4784354: 0x477dea0, 0x477df30: 0x4773b90, 0x477dffa: 0x47735e0,
    0x4773da2: 0x4783f20, 0x4783f86: 0x4777cc0, 0x47737fe: 0x47798c0,
    0x59dbbb4: 0x57d32a0, 0x57d335e: 0x50dd140, 0x50dd35e: 0x5257fc0,
    0x5a60018: 0x59db3a0, 0x59db400: 0x4ef76e0, 0x59db54f: 0x4ef7fb0,
    0x59db624: 0x4ef7fb0, 0x59db64a: 0x4ef8bb0,
}
SLOTS = {
    0x477deca: 0x1500d20, 0x477dfcb: 0x15027d0, 0x477e0af: 0x150b310,
    0x57d32c3: 0x1629690, 0x57d32cf: 0x154ce40, 0x57d32f0: 0x15027d0,
    0x57d33ed: 0x150b310, 0x59db5f2: 0x150b310, 0x477377e: 0x5ca4940,
    0x50dd2de: 0x5ca4940, 0x4773744: 0x5ca4d50, 0x50dd2a4: 0x5ca4d50,
}
# Object call order is checked separately from the addresses. In particular,
# the two insert calls before the budget branch must have the same callee.
MAPS = {
    0x4ef76e0: (0x64eb9f8, 0x4efdc20),
    0x4ef7fb0: (0x64eba08, 0x4efc300),
    0x4ef8bb0: (0x64eba28, 0x4ef9b70),
}


def read(im, addr, size):
    at = im.offset(addr)
    return im.blob[at:at+size]


def evidence(im):
    slots = im.relative()
    edges = []
    for ip, dst in (DIRECT | SLOTS).items():
        indirect = ip in SLOTS
        data = read(im, ip, 6 if indirect else 5)
        require(data.startswith(b'\xff\x15' if indirect else b'\xe8'), 'call')
        operand = displacement(ip, data, 2 if indirect else 1)
        require((slots[operand] if indirect else operand) == dst, 'call target')
        edges.append(dict(pc=ip, bytes=data.hex(), caller=im.fde(ip),
                          operand=operand, target=im.exact_fde(dst)))
    paths = []
    for ip, addr, expected in [
        (0x4784301, 0x43ec01, b'\xc0\xc0\x17/file_mod_time_tracker/\xc0\x05.json\0'),
        (0x4773c88, 0x4659e5, b'rmp'), (0x4773720, 0x7e15be, b'rmp'),
        (0x50dd280, 0x91c30a, b'rmp'), (0x4773d77, 0x7e1594, b'  '),
        (0x4783f74, 0x7e1c4f, b'bucket_limit_mult_threshold'),
        (0x4773cf9, 0x7e1c4f, b'bucket_limit_mult_threshold'),
        (0x477e06b, 0x43dc01, b'1could not load file, using default value. Error: \xc0\0'),
        (0x57d33af, 0x432625, b'&Error updating FileModTimeTracker for \xc0\x02: \xc0\0'),
        (0x59db5b0, 0x443c67, b'(Last load of FileModTimeTracker failed: \xc0\0'),
    ]:
        ins = read(im, ip, 7)
        require(displacement(ip, ins, 3) == addr and read(im, addr, len(expected)) == expected, 'literal')
        paths.append(dict(pc=ip, instruction=ins.hex(), operand=addr, data=expected.hex()))
    label = b'ip_rate_limiter_alert_config'
    require(displacement(0x47842ea, read(im, 0x47842ea, 7), 3) == 0x6497658 and
            slots[0x6497658] == 0x7e1c6a and read(im, 0x6497660, 8) == struct.pack('<Q', len(label))
            and read(im, 0x7e1c6a, len(label)) == label, 'IP config name')
    for addr, dest in [(0x477e05f, 0x64dfc28), (0x57d33a3, 0x64dfc28),
                       (0x57d338d, 0x57b97a0), (0x59db5a4, 0x4e395b0)]:
        require(displacement(addr, read(im, addr, 7), 3) == dest, 'formatter')
    require(slots[0x64dfc28] == 0x1457050, 'error display')
    for loc, row, col in [(0x6496e78, 119, 17), (0x64b0c18, 62, 13)]:
        require(im.location(loc, slots) == ('base/src/file_mod_time_tracker.rs', row, col), 'location')
    for ip in [0x477df94, 0x477e0c0, 0x477e116]:
        require(read(im, ip+2, 8) == struct.pack('<d', 5.0), 'cadence')
    for ip in [0x477df8c, 0x477e0e9]:
        require(read(im, ip, 8) == bytes.fromhex('48c7431864000000'), 'default')
    ranges = []
    for a, b in [(0x4784285, 0x47843ab), (0x477dea0, 0x477e143),
                 (0x4773c88, 0x4773dec), (0x4783f49, 0x4784080),
                 (0x1500d20, 0x1500ded), (0x57d32a0, 0x57d34f6),
                 (0x59db563, 0x59db629)]:
        bounds = im.fde(a)
        require(b <= bounds[1], 'crossed FDE')
        ranges.append(dict(pc=a, fde=bounds, data=read(im, a, b-a).hex()))
    return dict(target_sha256=SHA256, calls=edges, literals=paths, ranges=ranges, records=[])


def objects(directory):
    deps = directory / 'release/deps'
    root, = (f.name for f in deps.glob('rate_config-????????????????')
             if f.samefile(deps.parent / 'rate-config'))
    return {crate: [Object(f) for f in sorted(deps.glob(root + '.' + crate + sep + '*.o'))]
            for crate, sep in [('rate_config', '.'), ('net_utils', '-'), ('anyhow', '-')]}


def children(entry, fragment):
    obj, _, sec, _ = entry
    return [sym.removeprefix('.text.') for _, _, _, (sym, *_) in obj.rela(sec) if fragment in sym]


def qualify(im, start, body, entry):
    obj, _, sec, _ = entry
    bindings = []
    for at, kind, addend, (symbol, section, pos, _, _) in obj.rela(sec):
        dest = displacement(start, body, at) - 4 - addend
        row = dict(offset=at, symbol=stable(symbol), operand=dest)
        if kind == 2:
            require(start in MAPS and addend == -5 and dest == 0x450790, 'shuffle literal address')
            constant = obj.data[section][pos:pos+16]
            require(len(constant) == 16 and constant == read(im, dest, 16), 'shuffle literal bytes')
            row['literal'] = constant.hex()
        elif kind == 4:
            require(addend == -4, 'direct addend')
            name, pc = ('8hash_one', 0x4e527a0) if start in MAPS else ('7display', 0x1456ae0)
            require(name in symbol and dest == pc, 'direct helper')
            row['callee'] = im.exact_fde(pc)
        else:
            require(kind == 9 and addend == -4, 'indirect relocation')
            slot, pc = MAPS.get(start, (0x64df720, 0x167fa70))
            require(dest == slot and im.relative()[slot] == pc, 'indirect helper')
            require(('reserve_rehash' if start in MAPS else '9Formatter3pad') in symbol, 'helper binding')
            row['callee'] = im.exact_fde(pc)
        bindings.append(row)
    require(len(bindings) == (2 if start == 0x4ef76e0 else 3 if start in MAPS else 1), 'fixup count')
    return bindings


def replay(directory):
    im = load_image()
    report = evidence(im)
    groups = objects(directory)
    root = groups['rate_config']
    def pick(fragment):
        return select(root, fragment, 0)
    charge = pick('7exceeds')
    reload = pick('17reload_if_changed')
    reset = pick('RateBuckets$LT$K$C$C$C$O$GT$5reset')
    require(children(reset, '17reload_if_changed') == [reload[1]], 'reset to reload')
    require(children(charge, '5reset') == [reset[1]], 'charge to reset')
    first, second, third = children(charge, '6insert')
    require(first == second and first != third, 'distinct map and set')
    entry, = children(charge, '11rustc_entry')
    # One distinct callee each; later sources call it from more than one site.
    error, = dict.fromkeys(children(reload, 'anyhow..Error$GT$3fmt'))
    path, = dict.fromkeys(children(reload, 'String'))
    # <&T as Display>::fmt; a later charge also calls LimitedDisplay's fmt.
    display, = children(charge, '$RF$T$u20$as$u20$core..fmt..Display')
    helpers = {0x4ef76e0: pick(entry), 0x4ef7fb0: pick(first), 0x4ef8bb0: pick(third),
               0x4e395b0: pick(display), 0x57b97a0: pick(path),
               0x1457050: select(groups['anyhow'], error, 0)}
    other = {0x57d32a0: reload, 0x59db990: reset, 0x50dd140: pick('MultiplierStore$GT$4load'),
             0x4773b90: pick('13write_default'), 0x15027d0: pick('MultiplierStore$GT$8modified'),
             0x1500d20: pick('MultiplierStore$GT$7is_file')}
    for pc, (_, callee) in MAPS.items():
        reserve, = children(helpers[pc], 'reserve_rehash')
        other[callee] = select(groups['net_utils'], reserve, 0)
    chunks, offset = [], 0
    for pc, item in (helpers | other | {0x59db3a0: charge, 0x477dea0: pick('34open$u7b$')}).items():
        obj, name, sec, code = item
        _, end = im.exact_fde(pc)
        body = read(im, pc, end-pc)
        record = dict(start=pc, end=end, symbol=stable(name),
                      source_offset=offset, source_size=len(code),
                      source_body_sha256=sha(code), target_body_sha256=sha(body),
                      comparison=None)
        if pc in (0x59db3a0, 0x477dea0):
            record['boundary_gap'] = 'fused guard' if pc == 0x59db3a0 else 'reification shim'
        if len(body) == len(code):
            relocs = [dict(offset=a, kind=k, addend=b) for a, k, b, _ in obj.rela(sec)]
            record.update(relocations=relocs, comparison=compare(code, body, relocs))
        if pc in helpers:
            require(record['comparison'] and record['comparison']['relocation_qualified'], 'helper mismatch')
            record['bindings'] = qualify(im, pc, body, item)
            changed = bytearray(body)
            changed[0] ^= 1
            require(not compare(code, changed, relocs)['relocation_qualified'], 'opcode mutation')
            for reloc in relocs:
                changed = bytearray(body)
                changed[reloc['offset']] ^= 1
                require(compare(code, changed, relocs)['relocation_qualified'], 'field mask')
                try:
                    qualify(im, pc, changed, item)
                except ValueError:
                    continue
                raise ValueError('changed helper operand accepted')
        chunks.append(code.hex() + '\n')
        offset += len(code)
        report['records'].append(record)
    report['helpers'] = summarize([r['comparison'] for r in report['records'] if r['start'] in helpers])
    return report, ''.join(chunks)


def expected(with_cache):
    """Keep the earlier probe and allow the verified post-reload cache call."""
    result = json.loads((HERE/'records.json').read_text(encoding="utf-8"))
    code = (HERE/'rebuilt.hex').read_text(encoding="utf-8").splitlines(keepends=True)
    if with_cache:
        rows = result['records']
        i, = (i for i, row in enumerate(rows) if row['start'] == 0x57d32a0)
        code[i] = (HERE/'argument-cache.hex').read_text(encoding="utf-8")
        body = bytes.fromhex(code[i])
        require(rows[i]['source_size'] == 344 and len(body) == 421, 'cache delta')
        delta = len(body) - rows[i]['source_size']
        rows[i].update(source_size=len(body), source_body_sha256=sha(body))
        for row in rows[i+1:]:
            row['source_offset'] += delta
    return json.dumps(result, indent=2)+'\n', ''.join(code)


def compared(report):
    """Everything but the sizes of bodies that never had a comparable extent."""
    report = json.loads(json.dumps(report))
    for row in report['records']:
        del row['source_offset']
        if row['comparison'] is None:
            require('boundary_gap' in row or row['source_size'] != row['end']-row['start'], 'new extent match')
            del row['source_size'], row['source_body_sha256']
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    report, raw = replay(args.directory)
    size, = (r['source_size'] for r in report['records'] if r['start'] == 0x57d32a0)
    current = size != 344
    data = json.dumps(report, indent=2)+'\n'
    if args.write:
        require(not current, 'keep the original comparison and the argument cache delta separate')
        (HERE / 'records.json').write_text(data, encoding="utf-8")
        (HERE / 'rebuilt.hex').write_text(raw, encoding="utf-8")
    elif size in (344, 421):
        require((data, raw) == expected(current), 'config probe changed')
    else:
        # The later reload moves code between units, which changes unmatched bodies only.
        require(compared(report) == compared(json.loads(expected(False)[0])), 'compared body changed')
    print(SHA256, report['helpers'])
    print(len(report['calls']), 'calls, 6 opcode and 11 operand mutations checked')
    for r in report['records']:
        print(hex(r['start']), r['end']-r['start'], r['source_size'],
              r.get('boundary_gap') or (r['comparison']['raw_equal_bytes'] if r['comparison'] else 'extent mismatch'))
