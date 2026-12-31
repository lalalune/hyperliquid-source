"""Static bindings for the #115 overlap report. The roots are never executed."""
import argparse
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
prior = runpy.run_path(str(HERE.parent / 'RE-012-node115-json-framing/proof.py'))
Probe, image, require, row, displacement, compare, sha = (
    prior[k] for k in ('Probe', 'image', 'require', 'row', 'displacement', 'compare', 'sha'))
FRAME, MAP, STATS = 0x47744e0, 0x4776230, 0x4771750
prior['SYMBOLS'][MAP] = 'Serializer11collect_map'
DEST = [0x64df480, 0x4779470, MAP, 0x64df4a0, 0x64df4a0, 0x4775060, 0x64df4a0,
        0x14c37f0, 0x4787e90, 0x4787e90, 0x14cac50, 0x64df498, 0x64df4a0, 0x63f0a50]
KEYS = [(57, 0x477178a, 0x7e1447, b'n'), (120, 0x47717b7, 0x7e1448, b'total'),
        (155, 0x47717dd, 0x7e144d, b'max')]
ALLOC = [(0x64df580, '_rjem_rallocx', 0x635a790), (0x64df588, '_rjem_realloc', 0x635a7a0),
         (0x64df590, '_rjem_mallocx', 0x63577f0), (0x64df480, '_rjem_malloc', 0x6355830)]


def root(u):
    fn, = (u.func(None, (n, '', 0, 0, 2)) for n in u.all
           if not n.startswith('.') and '4logs5roots17h' in n)
    wrapper = u.child(fn, 20, '4logs5write')
    require(wrapper[3] == b'\xe9\0\0\0\0', 'frame wrapper')
    return u.child(wrapper, 1, '11write_frame')


def destination(im, field):
    return displacement(field, im.read(field, 4), 0)


def schema(im, u, fn):
    iterator = u.child(fn, 341, '11collect_map')
    entry = u.child(iterator, 260, '15serialize_entry')
    escaped = u.child(entry, 103, '27format_escaped_str_contents')
    stats = u.child(entry, 181, 'WriterDelay')
    require(destination(im, 0x47765ff) == destination(im, 0x4776916) == 0x4778320
            and destination(im, 0x4776657) == STATS, 'map calls')
    fields = {r[0]: r for r in stats[0].rela(stats[2])}
    keys = []
    for off, field, address, expected in KEYS:
        _, kind, add, sym = fields[off]
        obj, sec, pos = u.data(stats[0], sym)
        raw = obj.data[sec][pos:]
        require((kind, add) == (2, -4) and destination(im, field) == address, 'key pointer')
        require(raw == expected == im.read(address, len(expected)), 'key bytes')
        keys.append(dict(offset=off, field=field, address=address, key=raw.decode()))
    return dict(keys=keys, escaped_string_sha256=sha(escaped[3]), entry_sha256=sha(entry[3]),
                stats_sha256=sha(stats[3]), stats_length=len(stats[3]))


def growth(im, u, children):
    # The two original CGUs use separate reserve and finish_grow functions.
    # Check each body down to the shared allocator slots. No helper credit.
    reserve = children[0x14cac50]
    require(reserve == children[0x4787e90], 'reserve instance')
    grow = u.child(reserve, 96, '11finish_grow')
    evidence = []
    for pc, leaf in [(0x14cac50, 0x14cab60), (0x4787e90, 0x4787da0)]:
        for addr, fn in [(pc, reserve), (leaf, grow)]:
            rec = row(im, u, addr, fn, 0)
            require(rec['comparison']['relocation_qualified'], 'growth body')
            bindings = []
            error = (0x64df498, 'raw_vec12handle_error', 0x141e264)
            calls = [error, (leaf, '11finish_grow', None), error] if addr == pc else ALLOC
            for rel, (dst, symbol, got) in zip(fn[0].rela(fn[2]), calls, strict=True):
                off, kind, add, sym = rel
                require(destination(im, addr + off) == dst and symbol in sym[0]
                        and add == -4 and kind == (9 if got else 4), 'growth destination')
                if got:
                    require(im.relative()[dst] == got, 'allocator')
                bindings.append(dict(offset=off, destination=dst, symbol=symbol, resolved=got))
            evidence.append(dict(start=addr, target_sha256=rec['target_body_sha256'],
                                 source_sha256=sha(fn[3]), length=len(fn[3]), bindings=bindings))
    return evidence


def run(work):
    im = image()
    u = Probe(work / 'valid')
    fn = root(u)
    require(im.exact_fde(0x47718a0)[1] == 0x4771db9 and im.read(0x4771af3, 1) == b'\xe8'
            and destination(im, 0x4771af4) == FRAME, 'drain caller')
    rec = row(im, u, FRAME, fn, 0)
    require(rec['comparison']['relocation_qualified'], 'frame')
    body = bytes.fromhex(rec['target'])
    children = {}
    rec['bindings'] = [prior['bind'](im, im.relative(), u, FRAME, fn, body, field, dest, children)
                       for field, dest in zip(fn[0].rela(fn[2]), DEST, strict=True)]
    rec['schema'] = schema(im, u, fn)
    fde, = (f for f in prior['eh_frame_records'](im.blob, prior['sections'](im.blob))[1]
            if f['start'] == FRAME)
    sec = '.gcc_except_table.' + fn[1]
    raw = fn[0].data[sec]
    require(len(raw) == 40 and not list(fn[0].rela(sec)) and
            im.read(fde['lsda'], 40) == raw, 'exception table')
    rec['lsda'] = dict(address=fde['lsda'], raw=raw.hex())
    bad = Probe(work / 'control')
    altered = root(bad)
    require(altered[3] == fn[3], 'control should preserve frame instructions')
    try:
        schema(im, bad, altered)
    except ValueError as exc:
        require(str(exc) == 'key bytes', 'wrong control failure')
    else:
        raise ValueError('Total in place of total passed')
    gaps = []
    for pc in (0x4779470, MAP, 0x4775060, 0x14c37f0):
        child = children[pc]
        gaps.append(dict(start=pc, size=im.exact_fde(pc)[1]-pc, compiled=len(child[3]),
                         sha256=sha(child[3])))
    return dict(target_sha256=prior['SHA256'], records=[rec], uncredited_support=gaps,
                reserve_paths=growth(im, u, children)), fn[3]


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('work', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    result, body = run(args.work)
    for name, text in [('records.json', json.dumps(result, indent=2, sort_keys=True)+'\n'),
                       ('rebuilt.hex', body.hex()+'\n')]:
        if args.write:
            (HERE / name).write_text(text)
        else:
            require((HERE / name).read_text() == text, name)
    rec, = result['records']
    print(HERE.name, result['target_sha256'])
    print(hex(FRAME), rec['comparison'], 'bindings', len(rec['bindings']))
    print('LSDA', len(rec['lsda']['raw'])//2, 'bytes. Same frame with Total rejected.')
