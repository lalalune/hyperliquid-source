"""RE-012. Compare the two LZ4 array code generation outcomes to node #115."""
import argparse
import json
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
ENDPOINT = HERE.parent/'RE-012-node115-report-endpoints'
JSON = HERE.parent/'RE-012-node115-report-json'
TIMERS = HERE.parent/'RE-012-node115-report-timers'
sys.path.insert(0, str(HERE.parent/'RE-012-node115-registry-keys'))
from replay import SHA256, Object, Units, compare, displacement, image, require, row, select, sha, stable

ROWS, TRAFFIC, KEY, COUNT = 0x4776de0, 0x47775c0, 0x4781f10, 0x4779320
COPY, FLOAT, ZMIJ, GROW = 0x64df508, 0x64e13d0, 0x5d0e4c0, 0x4787e90
OPERANDS = [KEY, COUNT, COPY, COUNT, COPY, FLOAT, COPY]*2 + [GROW]*22
INTEGER = 'Sealed$u20$for$u20$u64$GT$5write'
SEQUENCE = 'Serializer11collect_seq'


class Roots(Units):
    def __init__(self, directory):
        self.all, self.binary = {}, 'rows'
        self.group = [Object(p) for p in sorted(directory.glob('rows.*.o'))]
        for obj in self.group:
            for n, s, v, z, k in obj.symbols:
                if s and n:
                    self.all.setdefault(n, []).append((obj, s, v, z, k))
        root = select(self.group, '4logs5roots', 0)
        self.traffic = self.child(root, 20, SEQUENCE)
        self.peers = self.child(root, 37, SEQUENCE)
        require(self.peers != self.traffic, 'two different arrays')


def callers(im, linked):
    calls = []
    for site, owner, dest in [(0x4785346, 0x4784e90, 0x476f4a0),
                              (0x476f616, 0x476f4a0, 0x4774080),
                              (0x477410b, 0x4774080, ROWS),
                              (0x477433b, 0x47742b0, TRAFFIC)]:
        op = im.read(site, 5)
        require(im.fde(site) == im.exact_fde(owner) and op[0] == 0xe8 and
                displacement(site, op, 1) == dest, 'caller')
        calls.append(dict(site=site, instruction=op.hex(), destination=im.exact_fde(dest)))
    tasks = runpy.run_path(str(TIMERS/'proof.py'))
    linked.group = {obj for entries in linked.all.values() for obj, *_ in entries}
    poll = tasks['vtables'](linked)[tasks['LZ4']][1]
    writer = linked.child(poll, 254, '4logs5write')
    frame = linked.child(writer, 377, '11write_frame')
    # Inlining in the unmatched frame varies across Foundation builds.
    (field,) = [o for o, _, _, sym in frame[0].rela(frame[2]) if SEQUENCE in sym[0]]
    seq = linked.child(frame, field, SEQUENCE)
    return calls, seq


def bind(im, u, children, body, field, dest):
    offset, kind, add, sym = field
    require(add == -4 and displacement(ROWS, body, offset) == dest, 'redirect')
    result = dict(offset=offset, symbol=stable(sym[0]), destination=dest)
    if dest in (FLOAT, COPY):
        require(kind == 9 and body[offset-2:offset] == b'\xff\x15' and not sym[1], 'indirect call')
        if dest == COPY:
            require(sym[0] == im.imports[dest] == 'memcpy', 'copy slot')
            return result
        require(im.relative()[dest] == ZMIJ and sym[0] == children[ZMIJ][1], 'float slot')
        dest = ZMIJ
    else:
        require(kind == 4 and body[offset-1] == 0xe8 and
                u.func(u.peers[0], sym) == children[dest], 'direct call')
    result.update(target=im.exact_fde(dest), source_sha256=sha(children[dest][3]))
    return result


def run(cargo, directory):
    im = image()
    linked = Units(cargo, 'json-reports')
    calls, seq = callers(im, linked)
    u, alt = (Roots(directory/str(i)) for i in (2, 16))
    require(u.peers[1] == alt.peers[1] and u.traffic[1:] == alt.traffic[1:], 'same monomorphizations')
    require(alt.peers[3] == seq[3], 'linked peer control')
    element = linked.child(seq, 134, '17serialize_element')
    for off in (134, 146, 643, 655):
        require(linked.child(seq, off, '17serialize_element') == element and
                alt.child(alt.peers, off, '17serialize_element')[3] == element[3], 'tuple control')
    key = u.child(u.peers, 96, 'RegistryKey')
    require(key == u.child(u.traffic, 96, 'RegistryKey') == u.child(u.traffic, 525, 'RegistryKey'),
            'shared key')
    endpoint = linked.child(seq, 108, 'RegistryKey')
    require(endpoint == linked.child(seq, 617, 'RegistryKey'), 'linked shared key')
    number = u.child(u.peers, 158, INTEGER)
    grow = u.child(u.peers, 1231, 'do_reserve_and_handle')
    zmij = linked.child(seq, 338, '20write_to_zmij_buffer')
    require(zmij == linked.child(seq, 826, '20write_to_zmij_buffer'), 'linked float')
    children = {KEY: key, COUNT: number, ZMIJ: zmij, GROW: grow}
    result = dict(target_sha256=SHA256, calls=calls, records=[], supporting=[], unmatched=[])
    raw = bytearray()

    def capture(units, pc, fn, bucket):
        info = row(im, units, pc, fn, len(raw))
        raw.extend(fn[3])
        result[bucket].append(info)
        return info

    main = capture(u, ROWS, u.peers, 'records')
    require(main['comparison']['relocation_qualified'], 'array')
    previous = {}
    for path in (ENDPOINT, JSON):
        report = json.loads((path/'records.json').read_text())
        require(report['target_sha256'] == SHA256, 'previous digest')
        for r in report['records'] + report.get('supporting', []):
            previous[r['start']] = r
    for units, pc, fn in [(u, TRAFFIC, u.traffic), (u, COUNT, number), (u, GROW, grow),
                          (linked, KEY, endpoint), (linked, ZMIJ, zmij), (linked, 0x4776000, element)]:
        r = capture(units, pc, fn, 'supporting')
        require(r['comparison']['relocation_qualified'] and
                r['source_body_sha256'] == previous[pc]['source_body_sha256'] and
                r['target_body_sha256'] == previous[pc]['target_body_sha256'], 'prior body')
    for units, pc, fn, length in [(alt, ROWS, alt.peers, 1463), (u, KEY, key, 1159)]:
        r = capture(units, pc, fn, 'unmatched')
        require(len(fn[3]) == length and r['comparison'] is None, 'extent control')
    body = bytes.fromhex(main['target'])
    main['bindings'] = []
    masked, redirects = set(), 0
    for rel, dest in zip(u.peers[0].rela(u.peers[2]), OPERANDS, strict=True):
        main['bindings'].append(bind(im, u, children, body, rel, dest))
        off = rel[0]
        masked.update(range(off, off+4))
        bad = bytearray(body)
        bad[off] ^= 1
        require(compare(u.peers[3], bad, main['relocations'])['relocation_qualified'], 'masked field')
        try:
            bind(im, u, children, bad, rel, dest)
        except ValueError:
            redirects += 1
        else:
            raise ValueError('accepted redirect')
    unmasked = set(range(len(body))) - masked
    for off in unmasked:
        bad = bytearray(body)
        bad[off] ^= 1
        require(not compare(u.peers[3], bad, main['relocations'])['relocation_qualified'], 'mutation')
    result['controls'] = dict(unmasked=len(unmasked), redirects=redirects)
    return result, raw.hex()+'\n'


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('cargo', type=Path)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    report, raw = run(args.cargo, args.directory)
    for name, data in [('records.json', json.dumps(report, indent=2, sort_keys=True)+'\n'), ('rebuilt.hex', raw)]:
        if args.write:
            (HERE/name).write_text(data)
        else:
            require((HERE/name).read_text() == data, name+' changed')
    print(SHA256, report['controls'])
    for bucket in ('records', 'supporting', 'unmatched'):
        for r in report[bucket]:
            c = r['comparison']
            print(bucket, hex(r['start']), r['end']-r['start'], r['source_size'],
                  (c['raw_equal_bytes'], c['non_relocation_bytes'],
                   c['non_relocation_difference_offsets']) if c else 'extent mismatch')
