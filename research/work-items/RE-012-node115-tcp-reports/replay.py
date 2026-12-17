"""RE-012. Replay node #115 lazy TCP report tasks, line framing and writers."""
import argparse
import json
import runpy
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-012-node115-tcp-stream-polls'))
from verify import (SHA256, Object, compare, displacement, load_image, reporter_data, require,
                    select, sha, stable, summarize)


CALLS = {
    0x5c87d50: [0x47816dc, 0x478173b, 0x4785c9a, 0x4785cec],
    0x1546700: [0x47809ae, 0x47833db], 0x1546000: [0x47809bf],
    0x15d6730: [0x4780a1b, 0x4783434],
    0x5cf2150: [0x4781b40, 0x478514d], 0x5cf2d30: [0x4781bed, 0x47851ff],
    0x477d440: [0x4781cae], 0x477d970: [0x47852f9],
    0x476f920: [0x4781d12], 0x476f4a0: [0x4785346], 0x476f710: [0x47853bd],
    0x1629690: [0x476f93a, 0x476f4ba, 0x476f734],
    0x1546570: [0x476f980, 0x476f500, 0x476f780],
    0x47742b0: [0x476fa96], 0x4774080: [0x476f616], 0x4774800: [0x476f875],
    0x4779470: [0x4774301, 0x47740d1, 0x4774859],
    0x47775c0: [0x477433b], 0x4776de0: [0x477410b],
    0x4781f10: [0x477761f, 0x47777cc, 0x4776e3f, 0x47770c4],
    0x4772bc0: [0x4781fd6], 0x4778320: [0x4781f97, 0x4772dd8],
    0x4776000: [0x47748e3, 0x47748f1],
    0x5d0e4c0: [0x47776c8, 0x4777856, 0x4776fbe, 0x4774993],
    0x14c37f0: [0x477441b, 0x47741eb, 0x4774abd],
}
REFS = {
    # The task guards are checked before the map guards.
    0x4781461: (2, 0x64fdc68), 0x478146f: (2, 0x64fdc58),
    0x4781699: (3, 0x64fdc60), 0x47816f8: (3, 0x64fdc20),
    0x4785a26: (2, 0x64fdcb8), 0x4785a34: (2, 0x64fdcf8),
    0x4785c5f: (3, 0x64fdcb0), 0x4785cb1: (3, 0x64fdcc0),
    0x478099a: (3, 0x7e1be8), 0x4780a00: (3, 0x7e1bf3), 0x4780a07: (3, 0x6497428),
    0x47833ca: (3, 0x7e1c86), 0x4783419: (3, 0x7e1c93), 0x4783420: (3, 0x6497698),
    0x4781d2c: (3, 0x452b50), 0x4781d3a: (4, 0x458cd8),
    0x47853fd: (3, 0x450d70), 0x478540b: (4, 0x458f40),
    0x4781c51: (4, 0x64fdc20), 0x4781cb7: (4, 0x64fdc20),
    0x478527e: (4, 0x64fdcc0), 0x4785302: (4, 0x64fdcc0),
    0x47794d4: (3, 0x4783120), 0x4781f62: (3, 0x7e1c03), 0x4781f88: (3, 0x7e1c01),
}
SITES = {
    0x4781cdf: '4883fe020f83f2000000',  # sort from two rows, write even zero
    0x4785310: '4c8bb424b00000004d85f6742e',  # empty vector skips peer write
    0x478534b: '488b4424204885c0746d',  # total raw length controls the summary
    0x4785397: 'f20f5ed9488b4c2408488944243048894c2438f20f115c2440',
    0x47748da: '498b7710488d7c2438e818170000498b7718',
    0x4774901: 'f3410f7e4720',
    0x47823c7: 'f20f5ed9488b4424f84c89204c89680848896810f20f115818',
    0x4776e52: '498b7e08', 0x4776eb7: '498b7e10', 0x4776f23: 'f3410f7e4618',
    0x4783144: 'be54000000ff5020',
}


def native(im):
    slots = im.relative()
    edges, operands = [], []
    for pc, (at, dest) in REFS.items():
        insn = im.read(pc, at+4)
        require(displacement(pc, insn, at) == dest, f'reference {pc:#x}')
        operands.append(dict(pc=pc, fde=im.fde(pc), bytes=insn.hex(), destination=dest))
    for target, sites in CALLS.items():
        for pc in sites:
            insn = im.read(pc, 6)
            if insn[0] == 0xe8:
                insn = insn[:5]
            else:
                require(insn[:2] == b'\xff\x15', f'call {pc:#x}')
            operand = displacement(pc, insn, len(insn)-4)
            require(slots.get(operand, operand) == target, f'destination {pc:#x}')
            edges.append(dict(pc=pc, fde=im.fde(pc), bytes=insn.hex(), operand=operand,
                              target=im.exact_fde(target)))
    for pc, pattern in SITES.items():
        require(im.read(pc, len(pattern)//2).hex() == pattern, f'site {pc:#x}')
    require(im.read(0x7e1c01, 5) == b'InOut', 'direction')
    for a, b, interval in [(0x452b50, 0x458cd8, 30.), (0x450d70, 0x458f40, 300.)]:
        require(im.read(a, 16) + im.read(b, 8) == struct.pack('<ddd', *([interval]*3)), 'delay')
    # Keep the branch and the subcalls together, including the writer cleanup.
    captures = []
    for pc in [0x4780990, 0x47833c0, 0x476f920, 0x476f4a0, 0x476f710, 0x47742b0, 0x4774080,
               0x4774800, 0x4779470, 0x4781f10, 0x47775c0, 0x4776de0]:
        _, end = im.exact_fde(pc)
        captures.append(dict(start=pc, end=end, data=im.read(pc, end-pc).hex()))
    return dict(guards=reporter_data(im), calls=edges, references=operands, sites=SITES, captures=captures)


class Units:
    def __init__(self, directory):
        deps = directory / 'release/deps'
        stem, = (p.name for p in deps.glob('tcp_reports-????????????????')
                 if p.samefile(deps.parent/'tcp-reports'))
        self.net, self.functions, self.edges = [], {}, []
        for unit in ('net_utils', 'chrono', 'zmij'):
            for path in sorted(deps.glob(stem+'.'+unit+'-*.o')):
                obj = Object(path)
                if unit == 'net_utils':
                    self.net.append(obj)
                for n, s, v, size, kind in obj.symbols:
                    if kind == 2 and s.startswith('.text.') and not v and size == len(obj.data[s]):
                        self.functions.setdefault(n, []).append((obj, n, s, obj.data[s]))

    def child(self, parent, off, fragment):
        obj, name, section, _ = parent
        (r,) = (r for r in obj.rela(section) if r[0] == off)
        _, kind, add, (n, *_) = r
        n = n.removeprefix('.text.').removeprefix('unlikely.')
        require(kind in (2, 4, 9) and add == -4 and fragment in n, f'edge {off} to {fragment}')
        (child,) = self.functions[n]
        self.edges.append(dict(parent=stable(name), source_sha256=sha(obj.data[section]),
                               offset=off, child=stable(n), destination_sha256=sha(child[3])))
        return child

    def select_paths(self):
        # Start at the two real async closures. Follow the distinct instantiations
        # through DailyLiner and bound each formatted value at both ends.
        traffic = select(self.net, '4logs14traffic_logger28', 0)
        compression = select(self.net, '4logs9lz4_stats28', 0)
        layout = (len(traffic[3]), len(compression[3]))
        offsets = {(587, 652): (236, 250, 328), (442, 509): (245, 265, 333)}[layout]
        t = self.child(traffic, offsets[0], 'DailyLiner10write_with')
        c = self.child(compression, offsets[1], 'DailyLiner10write_with')
        total = self.child(compression, offsets[2], 'DailyLiner10write_with')
        require(len({t[1], c[1], total[1]}) == 3, 'three report payloads')
        fmt, endpoint, floats = [], [], []
        for writer, offset in [(t, 477), (c, 477), (total, 470)]:
            collect = self.child(writer, offset, '11collect_str')
            fmt.append(self.child(collect, 83, 'Display$GT$3fmt'))
        direct = any('RegistryKey$GT$9serialize' in n for n in self.functions)
        if direct:
            rows = [(t, (96, 525), (266, 664)), (c, (96, 757), (506, 1130))]
        else:
            rows = [(t, (219, 695), (382, 858)), (c, (245, 1081), (657, 1549))]
        for writer, endpoints, numbers in rows:
            seq = self.child(writer, 541 if direct else 550, '11collect_seq')
            fold = seq if direct else self.child(seq, 108, '8try_fold')
            for off in endpoints:
                method = 'RegistryKey$GT$9serialize' if direct else '17serialize_element'
                endpoint.append(self.child(fold, off, method))
            for off in numbers:
                floats.append(self.child(fold, off, '20write_to_zmij_buffer'))
        floats.append(self.child(total, 969, '20write_to_zmij_buffer'))
        for group in [fmt, endpoint, floats]:
            require(len({row[1] for row in group}) == 1, 'divergent child identity')
        ip = self.child(endpoint[0], 199 if direct else 205, 'Ipv4Addr$GT$9serialize')
        escape = self.child(ip, 537, '27format_escaped_str_contents')
        require(self.child(endpoint[0], 136 if direct else 134, '27format_escaped_str_contents')[1] == escape[1],
                'address and direction escaping')
        return [(0x4772bc0, ip), (0x4783120, fmt[0]), (0x4781880, traffic), (0x4784e90, compression),
                (0x4778320, escape), (0x1628bc0, self.child(fmt[0], 21, 'NaiveDate$u20$as')),
                (0x162a760, self.child(fmt[0], 77, 'NaiveTime$u20$as')), (0x5d0e4c0, floats[0]),
                (0x4781f10, endpoint[0])]


def resolve(im, pc, body, obj, reloc):
    off, k, add, (n, sec, index, *_) = reloc
    require(add == -4, 'addend')
    address = displacement(pc, body, off)
    if pc == 0x4772bc0:
        if k == 2:
            pairs = ''.join(f'{i:02d}' for i in range(100)).encode()
            require(address == 0x7e14cc and obj.data[sec][index:index+200] == pairs == im.read(address, 200),
                    'decimal pairs')
            return dict(offset=off, operand=address, table_sha256=sha(pairs))
        target, fragment = ((0x4778320, '27format_escaped_str_contents') if off == 537
                            else (0x4787e90, 'do_reserve_and_handle'))
        require(k == 4 and address == target and fragment in n, 'IPv4 helper')
    else:
        slot, target, fragment = {21: (0x64e1158, 0x1628bc0, 'NaiveDate$u20$as'),
                                  77: (0x64e1160, 0x162a760, 'NaiveTime$u20$as')}[off]
        require(k == 9 and address == slot and im.relative()[slot] == target and fragment in n, 'date/time')
    return dict(offset=off, operand=address, symbol=stable(n), target=target)


def replay(directory):
    im = load_image()
    im.read = lambda va, n: im.blob[im.offset(va):im.offset(va)+n]
    units = Units(directory)
    paths = units.select_paths()
    report = dict(target_sha256=SHA256, native=native(im), source_edges=units.edges, records=[])
    raw, offset, mutations, redirects = [], 0, 0, 0
    for pc, (obj, name, sec, code) in paths:
        _, end = im.exact_fde(pc)
        body = im.read(pc, end-pc)
        rel = list(obj.rela(sec))
        masks = [dict(offset=i, kind=k, addend=a) for i, k, a, _ in rel]
        row = dict(start=pc, end=end, target=body.hex(), target_body_sha256=sha(body), symbol=stable(name),
                   source_offset=offset, source_size=len(code), source_body_sha256=sha(code),
                   relocations=masks, comparison=None)
        raw.append(code.hex()+'\n')
        offset += len(code)
        report['records'].append(row)
        if pc in (0x4781880, 0x4784e90, 0x4781f10):
            require(len(code) != len(body), 'revisit mismatch')
            continue
        row['comparison'] = compare(code, body, masks)
        require(row['comparison']['relocation_qualified'], f'comparison {pc:#x}')
        if pc in (0x4772bc0, 0x4783120):
            row['bindings'] = [resolve(im, pc, body, obj, r) for r in rel]
            for r in rel:
                bad = bytearray(body)
                bad[r[0]] ^= 1
                require(compare(code, bad, masks)['relocation_qualified'], 'displacement field')
                try:
                    resolve(im, pc, bad, obj, r)
                except ValueError:
                    redirects += 1
                else:
                    raise ValueError('redirected reference')
        occupied = {i for off, *_ in rel for i in range(off, off+4)}
        for i in range(len(body)):
            if i in occupied:
                continue
            bad = bytearray(body)
            bad[i] ^= 1
            require(not compare(code, bad, masks)['relocation_qualified'], 'instruction mutation')
            mutations += 1
    report['summary'] = summarize([r['comparison'] for r in report['records'] if r['comparison']])
    report['controls'] = dict(instructions=mutations, operands=redirects)
    return report, ''.join(raw)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    result, data = replay(args.directory)
    if result['records'][2]['source_size'] == 442:
        # Check the boxed tasks under both endpoint representations.
        check = runpy.run_path(str(HERE.parent/'RE-012-node115-report-timers/writers.py'))
        check['verify'](HERE, result, data, args.write)
    else:
        for filename, contents in [('records.json', json.dumps(result, indent=2)+'\n'), ('rebuilt.hex', data)]:
            if args.write:
                (HERE / filename).write_text(contents)
            else:
                require((HERE / filename).read_text() == contents, filename+' differs')
    print(SHA256, result['summary'], result['controls'])
    for row in result['records']:
        cmp = row['comparison']
        print(hex(row['start']), row['end']-row['start'], row['source_size'],
              (cmp['raw_equal_bytes'], cmp['non_relocation_bytes']) if cmp else 'extent mismatch')
