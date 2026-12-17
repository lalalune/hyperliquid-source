"""RE-012. Verify the IP rate configuration reload and its error lifetimes on #115."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-012-node115-ip-config-file'))
import routes
from abci_greeting_115 import eh_frame_records, parse_lsda, sections
from replay import SHA256, Units, compare, displacement, image, require, row, sha, stable

RELOAD, RESET, OPEN, CHARGE = 0x57d32a0, 0x59db990, 0x477dea0, 0x59db3a0
LIMIT, CACHE, ONCE, LOCATION = 0x582a220, 0x64f01c0, 0x63fe250, 0x63fe278
RESUME = 0x63f0a50
DESTS = [0x64e0990, 0x64e0008, 0x64e0a10, 0x50dd140, 0x57b97a0, 0x64dfc28,
         0x432625, LIMIT, 0x43b857, 0x64e0b18, CACHE, CACHE, CACHE, ONCE, LOCATION,
         0x64df9f0, RESUME, RESUME, RESUME, 0x64df4c0]
GOT = {
    0x64e0990: ('Utc3now', 0x1629690), 0x64e0008: ('Cadence4tick', 0x154ce40),
    0x64e0a10: ('13modified_time', 0x15027d0), 0x64dfc28: ('anyhow..Error$GT$3fmt', 0x1457050),
    0x64e0b18: ('rate_reload6report', 0x150b310), 0x64df9f0: ('Once4call', 0x5c87d50),
    0x64df4c0: ('panic_in_cleanup', 0x1680cab), 0x64e0120: ('9Arguments', 0x1688720),
    0x64df6f0: ('3fmt5write', 0x1680500),
}
LOCAL = {0x50dd140: '4load4read', 0x57b97a0: 'StringNt', LIMIT: 'LimitedDisplay'}
LITERALS = {
    0x43b857: b'\xc0\0', 0x432625: b'&Error updating FileModTimeTracker for \xc0\x02: \xc0\0',
    0x43dc01: b'1could not load file, using default value. Error: \xc0\0',
    0x443c67: b'(Last load of FileModTimeTracker failed: \xc0\0',
    0x446b15: b'\x0emissing file: \xc0\0', 0x9365e2: b'[...]', 0x7e13e7: b'[...]',
}
TABLES = {
    CACHE: (32, [(0, 'FnOnce9call_once', 0x1568de0)]),
    ONCE: (40, [(24, 'vtable.shim', 0x1568980), (32, 'call_once_force', 0x155fd80)]),
    0x64b0ec0: (48, [(24, '9write_str', 0x14cd3b0), (32, '10write_char', 0x57d66c0),
                    (40, '9write_fmt', 0x57d6880)]),
    0x6496410: (48, [(24, '9write_str', 0x14cd3b0), (32, '10write_char', 0x4767320),
                    (40, '9write_fmt', 0x4767420)]),
}


def root(u, fragment):
    n, = (n for n in u.all if fragment in n and not n.startswith('.'))
    return u.func(None, (n, '', 0, 0, 2))


def constant(u, fn, off, addr):
    (_, k, a, sym), = (r for r in fn[0].rela(fn[2]) if r[0] == off)
    obj, sec, pos = u.data(fn[0], sym)
    literal = LITERALS[addr]
    require((k, a) == (2, -4) and obj.data[sec][pos:pos+len(literal)] == literal, 'format record')


def table(im, u, obj, sym, base, found):
    owner, section, at = u.data(obj, sym)
    data = owner.data[section][at:]
    refs = list(owner.rela(section))
    if base == LOCATION:
        (offset, kind, add, filename), = refs
        src, sec, index = u.data(owner, filename)
        size, line, col = struct.unpack_from('<QII', data, 8)
        path = src.data[sec][index+add:index+add+size]
        require((offset, kind, line, col) == (0, 1, 219, 20) and
                path == im.read(im.relative()[base], size) and path.endswith(b'/library/std/src/sync/once.rs')
                and data == im.read(base, 24), 'Once caller')
        return dict(bytes=data.hex(), path=path.decode())
    size, members = TABLES[base]
    require(data == im.read(base, size), f'table layout {base:#x}')
    children = []
    for (offset, fragment, pc), ref in zip(members, refs, strict=True):
        require(ref[:3] == (offset, 1, 0) and im.relative()[base+offset] == pc, 'table field')
        child = u.func(owner, ref[3])
        require(fragment in child[1] and found.setdefault(pc, child) == child, 'table specialization')
        children.append(dict(offset=offset, target=im.exact_fde(pc), symbol=stable(child[1])))
    return dict(bytes=data.hex(), children=children)


def bind(im, u, fn, start, code, rel, dest, found):
    off, kind, add, sym = rel
    require(add == (20 if start == RELOAD and off in (433, 482) else -4) and
            displacement(start, code, off) - add - 4 == dest, f'reference {off}')
    name = stable(sym[0])
    info = dict(offset=off, address=dest, symbol=name)
    if dest in GOT or dest in LOCAL:
        if dest in GOT:
            fragment, pc = GOT[dest]
            require(kind == 9 and im.relative()[dest] == pc, 'GOT destination')
        else:
            fragment, pc = LOCAL[dest], dest
            require(kind == (4 if pc == 0x50dd140 else 2), 'local call or address')
        child = u.child(fn, off, fragment)
        require(found.setdefault(pc, child) == child, 'shared function')
        return dict(info, function=im.exact_fde(pc), source_sha256=sha(child[3]))
    if dest == RESUME:
        stub = im.read(dest, 6)
        slot = displacement(dest, stub, 2)
        require(stub[:2] == b'\xff\x25' and kind == 4 and
                im.imports[slot] == name == '_Unwind_Resume', 'unwind import')
        return dict(info, slot=slot)
    require(kind == 2, 'data reference')
    if dest in LITERALS:
        constant(u, fn, off, dest)
        return dict(info, literal=LITERALS[dest].hex())
    if dest == CACHE:
        require('build_mode9ARGUMENTS' in name, 'argument cell')
    return dict(info, **table(im, u, fn[0], sym, dest, found))


def validate(im, u, fn, info, destinations, found):
    require(info['comparison']['relocation_qualified'], 'mismatched function')
    pc, code, fields = info['start'], bytes.fromhex(info['target']), info['relocations']
    masked = {i for f in fields for i in range(f['offset'], f['offset']+4)}
    info['bindings'] = []
    for rel, dest in zip(fn[0].rela(fn[2]), destinations, strict=True):
        info['bindings'].append(bind(im, u, fn, pc, code, rel, dest, found))
        bad = bytearray(code)
        bad[rel[0]] ^= 1
        require(compare(fn[3], bad, fields)['relocation_qualified'], 'masked control')
        try:
            bind(im, u, fn, pc, bytes(bad), rel, dest, {})
        except ValueError:
            continue
        raise ValueError('changed destination')
    for i in set(range(len(code))) - masked:
        bad = bytearray(code)
        bad[i] ^= 1
        require(not compare(fn[3], bad, fields)['relocation_qualified'], 'instruction control')
    info['controls'] = dict(unmasked=len(code)-len(masked), redirects=len(fields))


def unwind(im, fn):
    secs = sections(im.blob)
    fde, = (r for r in eh_frame_records(im.blob, secs)[1] if r['start'] == RELOAD)
    raw = fn[0].data['.gcc_except_table.' + fn[1]]
    require(fde['end'] == RELOAD+598 and fde['lsda'] == 0x3ce288 and
            len(raw) == 64 and raw == im.read(fde['lsda'], 64), 'exception table')
    entries = parse_lsda(im.blob, secs, fde)
    require(len(entries) == 9, 'call-site count')
    sites = {
        0x57d32f0: None, 0x57d330b: None, 0x57d335e: 0x57d34d4, 0x57d33ed: 0x57d34c5,
        0x57d3404: 0x57d34a6, 0x57d3445: 0x57d34b2, 0x57d349e: 0x57d34d4,
        0x57d34ad: None, 0x57d34d0: 0x57d34f0, 0x57d34e6: 0x57d34f0, 0x57d34eb: None,
    }
    for site, dest in sites.items():
        r, = (r for r in entries if r['start'] <= site < r['end'])
        require(im.read(site, 1) in (b'\xe8', b'\xff') and (r['landing'], r['action']) ==
                (dest, int(dest == 0x57d34f0)), f'unwind site {site:#x}')
    return dict(lsda=fde['lsda'], data=raw.hex(), rows=[dict(x, raw=x['raw'].hex()) for x in entries],
                checked=list(sites.items()))


def target(im):
    # Reuse the pinned caller, consumer, JSON and configuration-path checks.
    prior = routes.target(im)
    rel = im.relative()
    for addr, value in LITERALS.items():
        require(im.read(addr, len(value)) == value, 'target message')
    refs = {
        0x59dbbad: 0x64b6f68, 0x477e08b: 0x4769f70, 0x59db5d0: LIMIT,
        0x477363a: 0x446b15, 0x4773663: 0x4769f70, 0x50dd1c3: LIMIT,
        0x477366f: 0x43b857, 0x50dd1cf: 0x43b857,
        0x477e097: 0x43b857, 0x59db5dc: 0x43b857,
    }
    for pc, want in refs.items():
        require(displacement(pc, im.read(pc, 7), 3) == want, f'target data {pc:#x}')
    require(im.location(0x64b6f68, rel) == ('net_utils/src/rate_limiter.rs', 131, 20),
            'reset location')
    for site in (0x4773683, 0x50dd1e3):
        require(displacement(site, im.read(site, 6), 2) == 0x64df6e8 and
                rel[0x64df6e8] == 0x141e3a0, 'missing file format')
    for fast, branch, slow, resume in [(0x477df0f, 0x477df1c, 0x477e158, 0x477df22),
                                        (0x477e01b, 0x477e023, 0x477e1d8, 0x477e029)]:
        code = im.read(slow, 64)
        require(displacement(fast, im.read(fast, 6), 2) == CACHE+24 and
                displacement(branch, im.read(branch, 6), 2) == slow and
                [displacement(slow, code, i) for i in (3, 25, 32, 39, 55, 60)] ==
                [CACHE, CACHE+24, ONCE, LOCATION, 0x64df9f0, resume], 'open cache')
    require(im.read(0x150b350, 51) == bytes.fromhex(
        '498b7500498b5508410fb645108844240d410fb66d1140886c240e410fb645128844240f'
        '450fb66514410fb65d1541807d1300'), 'logger context and six flags')
    require(im.read(0x477df2d, 3) == bytes.fromhex('4889e9') and
            im.read(0x477dff7, 3) == bytes.fromhex('4889ea'), 'initial read and write location')
    ranges = [(0x59dbba9, 0x59dbbb9), (0x477df06, 0x477df61), (0x477dff1, 0x477e0b5),
              (0x477e158, 0x477e198), (0x477e1d8, 0x477e218), (0x59db573, 0x59db5fb),
              (0x4773629, 0x4773689), (0x50dd189, 0x50dd1e9), (0x150b321, 0x150b383)]
    return dict(edges=prior['prior_calls'], references=list(refs.items()),
                regions=[dict(start=a, data=im.read(a, b-a).hex()) for a, b in ranges])


def original_helpers(im, directory, save):
    # Follow the changed callers to the same helpers. Compare against the
    # earlier pinned bodies, without changing the historical negative results.
    config = routes.ipconfig
    u = Units(directory, 'rate-config')
    charge, refresh = root(u, '7exceeds17h'), root(u, '17reload_if_changed')
    helpers = {
        0x4ef76e0: u.child(charge, 157, '11rustc_entry'), 0x4ef7fb0: u.child(charge, 485, '6insert'),
        0x4ef8bb0: u.child(charge, 706, '6insert'), 0x4e395b0: u.child(charge, 549, 'Display'),
        0x57b97a0: u.child(refresh, 220, 'String'), 0x1457050: u.child(refresh, 242, 'anyhow'),
    }
    require(u.child(charge, 668, '6insert') == helpers[0x4ef7fb0], 'same set')
    old = json.loads((config.HERE/'records.json').read_text())
    for pc, fn in helpers.items():
        r = save(u, pc, fn, True)
        earlier, = (x for x in old['records'] if x['start'] == pc)
        r['bindings'] = config.qualify(im, pc, bytes.fromhex(r['target']), fn)
        require(all(earlier[k] == json.loads(json.dumps(r[k])) for k in ('source_body_sha256', 'target_body_sha256', 'bindings')),
                'changed rate helper')
    save(u, RELOAD, refresh, False)
    save(u, CHARGE, charge, False)

    u = Units(directory, 'ip-config-file')
    opening = u.child(root(u, '4file34open'), 103, '4open')
    refresh = root(u, '47reload_if_changed')
    reader = u.child(refresh, 160, '11read_config')
    modified = u.child(refresh, 79, '13modified_time')
    require(u.child(opening, 190, '11read_config') == reader and
            u.child(opening, 155, '13modified_time') == modified and
            u.child(opening, 134, '7is_file') == u.child(reader, 102, '7is_file'), 'file route')
    limited = u.child(refresh, 243, 'LimitedDisplay')
    for parent, off in [(opening, 411), (reader, 217)]:
        require(u.child(parent, off, 'LimitedDisplay')[3] == limited[3], 'shared limited display')
    constant(u, reader, 186, 0x446b15)
    constant(u, reader, 229, 0x43b857)
    constant(u, refresh, 216, 0x432625)
    require('format_inner' in u.child(reader, 243, 'format_inner')[1], 'missing-file format')
    io = u.child(reader, 155, '11read_config')
    decode = u.child(reader, 356, '11read_config')
    fmt = u.child(io, 62, '10format_err')
    helpers = {
        0x50dd4f0: io, 0x50dd610: decode, 0x4fcd700: u.child(io, 18, 'Display'),
        0x5101070: fmt, 0x50f06e0: u.child(decode, 180, 'serde_json..error..Error'),
        0x50f0580: u.child(io, 75, 'std..io..error..Error'),
        0x4ece230: u.child(fmt, 34, '3msg'), 0x4ece1f0: u.child(fmt, 54, '3msg'),
    }
    old = json.loads((routes.HERE/'records.json').read_text())
    for pc, fn in helpers.items():
        r = save(u, pc, fn, True)
        earlier, = (x for x in old['records'] if x['start'] == pc)
        r['bindings'] = [routes.bind(im, u, helpers, pc, fn[0], bytes.fromhex(r['target']), field)
                         for field in fn[0].rela(fn[2])]
        require(all(earlier[k] == json.loads(json.dumps(r[k])) for k in ('source_body_sha256', 'target_body_sha256', 'bindings')),
                'changed file helper')
    save(u, 0x15027d0, modified, True)
    save(u, 0x50dd140, reader, False)
    save(u, OPEN, opening, False)
    save(u, RELOAD, refresh, False)


def run(directory):
    im, u = image(), Units(directory, 'rate-reload')
    output = dict(target_sha256=SHA256, target_edges=target(im), records=[], support=[], negatives=[])
    bodies, offset = [], 0

    def save(units, pc, fn, qualified, main=False):
        nonlocal offset
        r = row(im, units, pc, fn, offset)
        require(bool(r['comparison'] and r['comparison']['relocation_qualified']) == qualified,
                f'review {units.binary} {pc:#x}')
        offset += len(fn[3])
        bodies.append(fn[3].hex()+'\n')
        output['records' if main else 'support' if qualified else 'negatives'].append(r)
        return r

    reset = root(u, 'GT$5reset17h')
    refresh = u.child(reset, 549, '17reload_if_changed')
    require(refresh == root(u, '17reload_if_changed') and
            im.read(0x59dbba9, 4) == bytes.fromhex('488d7b28'), 'reset receiver')
    found = {}
    validate(im, u, refresh, save(u, RELOAD, refresh, True, True), DESTS, found)
    output['unwind'] = unwind(im, refresh)
    charge, opening = root(u, '7exceeds17h'), root(u, 'TrackedMultiplier$LT$S$GT$4open17h')
    require(u.child(charge, 85, '5reset') == reset and
            u.child(opening, 136, '13modified_time') == found[0x15027d0] and
            u.child(opening, 252, '4load4read') == found[0x50dd140], 'construction and reset')
    for fn, lit, text, formatter, outer, report in [
            (opening, 0x43dc01, 374, 418, 430, 447), (charge, 0x443c67, 591, 626, 638, 659)]:
        constant(u, fn, text, lit)
        constant(u, fn, outer, 0x43b857)
        require(u.child(fn, formatter, 'LimitedDisplay') == found[LIMIT] and
                u.child(fn, report, '6report') == found[0x150b310], 'shared reporting')
    for pc, table_addr, suffix in [(LIMIT, 0x64b0ec0, 0x9365e2), (0x4769f70, 0x6496410, 0x7e13e7)]:
        fn = found[LIMIT]
        validate(im, u, fn, save(u, pc, fn, True),
                 [0x64e0120, table_addr, 0x43b857, 0x64df6f0, suffix], found)
    for pc, fn in found.items():
        if pc != LIMIT:
            save(u, pc, fn, pc not in (0x1629690, 0x154ce40, 0x50dd140, 0x150b310, 0x1568de0))
    for pc, fn in [(OPEN, opening), (CHARGE, charge), (RESET, reset)]:
        save(u, pc, fn, False)
    original_helpers(im, directory, save)
    return output, ''.join(bodies)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    result, raw = run(args.directory)
    for path, contents in [(HERE/'records.json', json.dumps(result, indent=2)+'\n'),
                           (HERE/'rebuilt.hex', raw)]:
        if args.write:
            path.write_text(contents)
        else:
            require(path.read_text() == contents, path.name)
    print(SHA256, result['records'][0]['comparison'])
    print('LSDA', len(result['unwind']['rows']), 'rows', len(result['unwind']['checked']), 'sites')
    for r in result['records'] + result['support'] + result['negatives']:
        c = r['comparison']
        print(r['binary'], hex(r['start']), r['end']-r['start'], r['source_size'],
              c['equal_non_relocation_bytes'] if c else '-', r.get('controls', ''))
