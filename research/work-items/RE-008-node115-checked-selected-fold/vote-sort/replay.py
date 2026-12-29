"""MIT. Compare vote sort entry, both small helpers and the intervening calls."""
from pathlib import Path
from runpy import run_path
from tempfile import TemporaryDirectory
from hashlib import sha256

D = Path(__file__).resolve().parent.relative_to(Path.cwd())
growth = D.parent/'vote-growth/replay.py'
g = run_path(str(growth))
c, prev, build, require, node = (g[k] for k in 'c prev build require node'.split())
main_sort, drift, quick, small = 0x36fe7d0, 0x3e33fd0, 0x42e7eb0, 0x43893e0
entry, recurse = 0x64e9420, 0x64e9cb0


def compare(obj, blob):
    error, free, resume, mem = (c[k] for k in 'ERROR FREE RESUME MEM'.split())
    plans = c['plans'](obj)
    path = {v: plans[v] for v in (c['SET'], c['SORT'])}
    path[main_sort] = ('driftsort_main', 326, [
        error, c['MALLOC'], c['call']('drift4sort', drift), free, error, resume, free, resume])
    path[small] = ('small_sort_general', 1771, [mem]*7 + [
        ('GOTPCREL', 'panic_on_ord_violation', 0x64dfb58),
        ('GOTPCREL', 'memcpy', 0x64df508), resume])
    links = c['verify'](obj, blob, path)
    require(links[entry] == links[main_sort], 'collector GOT binding')
    print('collector GOT ->', links[entry])
    frames = c['cmd']('readelf', '-wf', node).splitlines()
    symbols = c['symbols'](obj)
    for va, end, part in [(drift, 0x3e346b3, 'drift4sort'),
                          (quick, 0x42e8467, 'quicksort17')]:
        frame, = [l for l in frames if f'pc={va:016x}..{end:016x}' in l]
        print(frame)
        sym, = [k for k in symbols if part in k]
        sec = symbols[sym][0]
        a = c['section'](obj, sec)
        b = blob[va-4096:end-4096]
        print(sym, 'source', len(a), a.hex(), 'target', len(b), b.hex())
        refs = c['relocs'](obj, sec)
        if va == drift:
            require(links[va] == sec and len(a) == 1747, 'drift extent')
            quick_sym, = [k for k in symbols if 'quicksort17' in k]
            require(sum(expr.split('-')[0] == quick_sym for _, _, expr in refs) == 4,
                    'quick edges')
        else:
            require(len(a) == len(b) and a[0xda] != b[0xda], 'equal size counterexample')
            print('quick mismatch +0xda', a[0xda], b[0xda])
            require(refs[0][2].split('-')[0] == links[small], 'small helper')
            for off, mode, expr in refs:
                if mode != 'R_X86_64_PC32':
                    continue
                i = int(off, 16)
                dest = va+i+4+int.from_bytes(b[i:i+4], 'little', signed=True)
                name = expr.split('-')[0]
                data = c['section'](obj, name)
                print(hex(dest), expr, data.hex())
                if dest == 0x7c95f1:
                    require(data == b'mid > len' == blob[dest:dest+9], 'message')
                else:
                    require(dest in (0x64840d0, 0x64840e8) and
                            data == blob[dest-8192:dest-8192+24], 'Location')
                    file, _, _ = c['location'](obj, name)
                    require(file == blob[0x440d59:0x440d59+95], 'path')
    for site, opcode, dest in [(i, b'\xff\x15', recurse) for i in
                               (0x3e3415b, 0x3e3446f, 0x3e344e5, 0x3e3469b, 0x42e81f6)] + [
            (0x42e7ef0, b'\xe8', small), (0x42e840d, b'\xe8', drift)]:
        raw = blob[site-4096:site-4096+len(opcode)+4]
        require(raw.startswith(opcode) and
                site+len(raw)+int.from_bytes(raw[-4:], 'little', signed=True) == dest, 'call')
        print('target call', hex(site), raw.hex(), hex(dest))


def main():
    test = D/'boundaries.rs'
    blob = c['inputs']([growth, test, *g['files']], {
        entry: main_sort, recurse: quick, 0x64dfb58: 0x1686060,
        0x64df490: 0x141e251, 0x64840d0: 0x440d59, 0x64840e8: 0x440d59,
        0x64df498: 0x141e264, 0x64df480: 0x6355830, 0x64df4a0: 0x635de30})
    dynamic = c['cmd']('readelf', '-Wr', node).splitlines()
    for slot, name in [(0x64df508, 'memcpy@GLIBC_2.14'), (0x64dfb50, 'memcmp@GLIBC_2.2.5')]:
        line, = [l for l in dynamic if l.startswith(f'{slot:016x} ')]
        require('GLOB_DAT' in line and name in line, 'import')
        print(line)
    with TemporaryDirectory(dir='work') as tmp:
        t = Path(tmp).resolve()
        c['prepare'](t)
        obj = build(t, 'a', 'pic', 70)
        require(obj.read_bytes() == build(t, 'b', 'pic', 70).read_bytes(), 'repeat')
        print('identical objects', sha256(obj.read_bytes()).hexdigest())
        compare(obj, blob)
        with (t/'votes.rs').open('a') as out:
            print(test.read_text(encoding="utf-8"), file=out)
        prev['tests'](t)
    require(sha256(node.read_bytes()).hexdigest() == c['SHA'], 'final digest')


if __name__ == '__main__':
    main()
