#!/usr/bin/env python3
"""Recover relocations and code from three Rust probes. No node image is opened."""
from pathlib import Path
import json
import sys

from blind import PACKET, WINDOWS, digest, placer, require


def fields(obj, sec, off, n):
    for at, (kind, idx, add) in sorted(obj.relocations(sec).items()):
        if off <= at < off + n:
            yield at - off, kind, idx, add


def function(obj, sec, off, n, name):
    code, masks = obj.body(sec, off, n)
    return dict(symbol=name, code=code.hex(), sha256=digest(code), masks=masks,
                fields=[[at, kind, obj.symbol(idx), add] for at, kind, idx, add in fields(obj, sec, off, n)])


def describe(build, obj, idx, add):
    name, kind, s, v, n = obj.syms[idx]
    text = obj.text(name)
    if not s:
        pair = build.find(text)
        if not pair:
            return dict(external=text)
        obj, s, v, n, kind = pair
    section = obj.section_name(s)
    if kind == placer.SECTION and obj.sh[s][2] & 4:
        (names, _, v, n), = (row for row in obj.functions() if row[1:3] == (s, v + add + 4))
        text, kind = names[0], placer.FUNC
    if kind == placer.FUNC:
        return function(obj, s, v, n, text)
    raw = obj.section(s)[v:v + n if n else None]
    require(not obj.relocations(s) and len(raw) < 1024, 'unexpected non-scalar constant')
    return dict(constant=raw.hex(), section=section, alignment=obj.sh[s][8], offset=v, size=n)


def capture(work, key, paths, rows, lib):
    paths = [p for p in sorted(paths) if p.read_bytes()[:6] == b'\x7fELF\x02\x01']
    require(paths, f'no ELF files for {key}')
    build = placer.Build([p.read_bytes() for p in paths], lib)
    funcs = [(obj, sec, off, n, names[0]) for obj in build.objects for names, sec, off, n in obj.functions()]
    print(key, len(paths), 'objects', len(funcs), 'defined function places')
    roots, helpers = [], {}
    for row in rows:
        start, s = row['start'], row['source']
        n, begin = WINDOWS[start], s['offset']
        old = Path(s['path']).read_bytes()[begin:begin+n]
        require(len(old) == n and digest(old) == s['body_sha256'], 'prior source')
        hits = [f for f in funcs if f[3] == n and f[0].body(*f[1:4])[0] == old]
        print(hex(start), 'exact unlinked STT_FUNC candidates', len(hits))
        obj, sec, off, _, name = min(hits, key=lambda f:f[4])
        require(len(hits) == 1, 'ambiguous original source')
        item = function(obj, sec, off, n, name)
        item['start'], item['frame'] = start, obj.frame(sec, off)
        item['owner'] = paths[build.objects.index(obj)].name
        require(item['masks'] == tuple((at, 4) for at, *_ in item['fields']), 'relocation widths')
        for at, kind, idx, add in fields(obj, sec, off, n):
            label = obj.symbol(idx)
            require(kind in (2, 4, 9) and add == -4 and old[at:at+4] == bytes(4), 'unexpected field')
            rec = describe(build, obj, idx, add)
            require(helpers.setdefault(label, rec) == rec, 'nonunique helper label')
            print(f'  +{at:#05x} {kind:2d} {len(rec.get("code",""))//2:5d} {label[:100]}')
        roots.append(item)
    result = dict(roots=roots, helpers=helpers)
    if key == 'map':
        extra = {}
        ten = placer.Build([p.read_bytes() for p in sorted((work/'maps/ten').glob('retain.*.o'))
                            if p.read_bytes()[:4] == bytes.fromhex('7f454c46')])
        for label, info in helpers.items():
            if 'symbol' not in info:
                continue
            sym = info['symbol']
            see = ten.find(sym)
            if see and see[4] == placer.FUNC:
                obj, sec, off, n, _ = see
                alt = function(obj, sec, off, n, sym)
                if alt != info:
                    extra[label] = alt
        result['ten'] = extra
    return result


def main(work, dest):
    work = Path(work)
    prior = json.loads((PACKET/'prior.json').read_text())
    require(list(WINDOWS) == [w['start'] for w in prior], 'unexpected prior rows')
    deps = work/'assets/x86_64-unknown-linux-gnu/release/deps'
    lib = placer.library()
    results = []
    for key, paths, rows in [
        ('parse', sorted(deps.glob('hl_assets_nameparse_bin-*.o')), prior[:2]),
        ('pair', sorted(deps.glob('hl_i3908_p02a_bin-*.o')), prior[2:3]),
        ('map', sorted((work/'maps/link').glob('retain.*.o')), prior[3:]),
    ]:
        results.append(capture(work, key, paths, rows, lib))
    Path(dest).write_text(json.dumps(results, sort_keys=True, indent=2, default=bytes.hex) + '\n')
    print(dest, digest(Path(dest).read_bytes()))


if __name__ == '__main__':
    main(*sys.argv[1:])
