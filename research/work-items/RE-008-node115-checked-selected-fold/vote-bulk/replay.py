"""MIT. Follow vote set collection through right-edge repair."""
from pathlib import Path
from runpy import run_path
from tempfile import TemporaryDirectory
from hashlib import sha256

D = Path(__file__).resolve().parent.relative_to(Path.cwd())
pivot = D.parent/'vote-pivot/replay.py'
p = run_path(str(pivot))
c, g, cmd, require, node = (p[k] for k in 'c g cmd require node'.split())
bulk, steal = 0x3595c90, 0x3520bd0
sites = [0x6465038, 0x64650b0, 0x64650c8, 0x64651b8, 0x6465188, 0x64651a0, 0x6465110]
messages = [0x797cfc, 0x4585c0, 0x797e52, 0x797ea1, 0x797ed4, 0x797df5]


def compare(obj, blob):
    call, free, resume = c['call'], c['FREE'], c['RESUME']
    alloc = ('GOTPCREL', 'handle_alloc_error', 0x64df490)
    panic = ('GOTPCREL', '5panic', 0x64df730)
    move = ('GOTPCREL', 'memmove', 0x64df568)
    copy = ('GOTPCREL', 'memcpy', 0x64df508)

    def data(va):
        return 'PC32', 'anon.', va

    def assertion(msg, site):
        return [data(messages[msg]), data(sites[site]), panic]

    path = {
        c['SET']: ('BTreeSet', 425, [
            call('SpecFromIter', c['VEC']), c['MALLOC'], call('9bulk_push', bulk), free,
            call('insertion_sort_shift_left', c['SORT']), alloc,
            ('GOTPCREL', 'driftsort_main', p['entry']), free, resume]),
        bulk: ('9bulk_push', 1713, [c['MALLOC']]*3 + [
            free, call('bulk_steal_left', steal), alloc, *assertion(0, 0),
            alloc, *assertion(1, 1), alloc, data(sites[2]), c['UNWRAP'], free, free, resume])}
    links = c['verify'](obj, blob, path)
    repair = c['verify'](obj, blob, {steal: ('bulk_steal_left', 660, [
        move, copy, move, copy, *assertion(2, 3), *assertion(3, 4),
        *assertion(4, 5), *assertion(5, 6)])})
    syms = c['symbols'](obj)
    require(links[steal] == syms[repair[steal]][0], 'local section binding')
    print('bulk calls', links[steal])
    for va in sites + messages:
        name = (links | repair)[va]
        sec, offset, size = syms.get(name, (name, 0, None))
        raw = c['section'](obj, sec)
        payload = raw[offset:offset+size] if size is not None else raw
        if va in sites:
            require(len(payload) == 24 and offset == 0, 'Location extent')
            (off, kind, ref), = c['relocs'](obj, sec)
            require(int(off, 16) == 0 and kind == 'R_X86_64_64' and
                    payload[:16] == bytes(8) + (91).to_bytes(8, 'little'), 'path pointer')
            pool, _, extra = ref.partition('+')
            base, idx, _ = syms.get(pool, (pool, 0, None))
            start = idx + int(extra or '0', 16)
            file = c['section'](obj, base)[start:start+91]
            print(ref, file)
            require(file == blob[0x4344f8:0x4344f8+91], 'node.rs')
            pos = va-8192
        else:
            require(payload.startswith((b'assertion failed:', b'internal error:')), 'literal')
            pos = va
        require(payload == blob[pos:pos+len(payload)], 'payload')
        print(hex(va), name, payload.hex(), repr(payload))
    print('functions 3 bytes 2798 fields 44')


def main():
    files = [pivot, p['growth'], *g['files'], D/'share.rs', D/'exports.rs', D/'boundaries.rs']
    blob = c['inputs'](files, {**dict.fromkeys(sites, 0x4344f8), 0x64df730: 0x1680e60,
        0x64df830: 0x1680c10, 0x64df490: 0x141e251, 0x64df480: 0x6355830,
        0x64df4a0: 0x635de30, p['entry']: p['main_sort']})
    dyn = cmd('readelf', '-Wr', node).splitlines()
    for slot, name in [(0x64df508, 'memcpy@GLIBC_2.14'), (0x64df568, 'memmove@GLIBC_2.2.5')]:
        line, = [x for x in dyn if x.startswith(f'{slot:016x} ')]
        require('GLOB_DAT' in line and name in line, 'import')
        print(line)
    with TemporaryDirectory(dir='work') as tmp:
        t = Path(tmp).resolve()
        c['prepare'](t)
        with (t/'root.rs').open('a') as f:
            print((D/'share.rs').read_text(encoding="utf-8"), file=f)
        (t/'top.rs').write_text((g['files'][0]).read_text(encoding="utf-8") + (D/'exports.rs').read_text(encoding="utf-8"), encoding="utf-8")
        build = p['build']
        build.__globals__['growth'] = t/'replay.py'
        obj = build(t, 'a', 'pic', 70)
        require(obj.read_bytes() == build(t, 'b', 'pic', 70).read_bytes(), 'repeat')
        print('identical objects', sha256(obj.read_bytes()).hexdigest())
        compare(obj, blob)
        with (t/'votes.rs').open('a') as f:
            print((D/'boundaries.rs').read_text(encoding="utf-8"), file=f)
        p['prev']['tests'](t)
    require(sha256(node.read_bytes()).hexdigest() == c['SHA'], 'final digest')


if __name__ == '__main__':
    main()
