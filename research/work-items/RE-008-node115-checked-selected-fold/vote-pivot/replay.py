"""MIT. Resolve the vote collector's mutually recursive stable sort."""
from pathlib import Path
from runpy import run_path
from tempfile import TemporaryDirectory
from hashlib import sha256

D = Path(__file__).resolve().parent.relative_to(Path.cwd())
growth = D.parent/'vote-growth/replay.py'
g = run_path(str(growth))
c, prev, require, node = (g[k] for k in 'c prev require node'.split())
cmd = c['cmd']
main_sort, drift, quick, small = 0x36fe7d0, 0x3e33fd0, 0x42e7eb0, 0x43893e0
pivot, entry, recurse = 0x435cfa0, 0x64e9420, 0x64e9cb0


# Same recipe as vote-cleanup with sixteen CGUs and the vote-growth allocator.
def build(t, name, model='pie', limit=70):
    out = t/name
    out.mkdir()
    flags = ['rustc', '--edition=2024', '-O', '-Coverflow-checks=yes',
             '-Crelocation-model='+model, '-Ccodegen-units=16',
             f'--remap-path-prefix={t}=work/collector3926']
    cmd(*flags, '--crate-type=rlib', '--crate-name=node115_base',
        '--extern', f'hard_quorum_policy={t}/libhard_quorum_policy.rlib',
        t/'root.rs', '-o', out/'libnode115_base.rlib')
    cmd(*flags, '--crate-type=staticlib', '-Clto=thin',
        f'-Cllvm-args=-import-instr-limit={limit}', '--extern',
        f'node115_base={out}/libnode115_base.rlib', '-L', t, growth.parent/'top.rs', '-o', out/'libtop.a')
    members = [m for m in cmd('ar', 't', out/'libtop.a').splitlines()
               if 'node115_base.' in m and m.endswith('.o')]
    require(bool(members), 'members')
    cmd('ar', 'x', 'libtop.a', *members, cwd=out)
    cmd('ld', '-r', *sorted(members), '-o', 'combined', cwd=out)
    return out/'combined'


def compare(obj, blob):
    error, free, resume, mem = (c[k] for k in 'ERROR FREE RESUME MEM'.split())
    call = c["call"]
    path = {c["SET"]: ("BTreeSet", 425, [
        call("SpecFromIter", c["VEC"]), c["MALLOC"], call("9bulk_push", 0x3595c90), free,
        call("insertion_sort_shift_left", c["SORT"]),
        ("GOTPCREL", "handle_alloc_error", 0x64df490),
        ("GOTPCREL", "driftsort_main", entry), free, resume]),
        c["SORT"]: ("insertion_sort_shift_left", 238, [mem])}
    path[main_sort] = ('driftsort_main', 326, [
        error, c['MALLOC'], c['call']('drift4sort', drift), free, error, resume, free, resume])
    path[small] = ('small_sort_general', 1771, [mem]*7 + [
        ('GOTPCREL', 'panic_on_ord_violation', 0x64dfb58),
        ('GOTPCREL', 'memcpy', 0x64df508), resume])
    jump = ('GOTPCREL', 'quicksort17', recurse)
    copy = ('GOTPCREL', 'memcpy', 0x64df508)
    median = c['call']('median3_rec', pivot)
    path[pivot] = ('median3_rec', 224, [median]*3 + [mem]*2)
    path[quick] = ('quicksort17', 1463, [
        c['call']('small_sort_general', small), mem, mem, median, mem, mem, copy,
        jump, mem, copy, c['call']('drift4sort', drift),
        ('PC32', '.rodata', 0x7c95f1), ('PC32', '.data.rel.ro', 0x64840d0),
        ('GOTPCREL', 'panic_fmt', 0x64df6b8), ('PC32', '.data.rel.ro', 0x64840e8),
        ('GOTPCREL', 'slice_index_fail', 0x64df570)])
    path[drift] = ('drift4sort', 1763, [
        jump, mem, mem, mem, copy, jump, jump, copy, mem, mem, jump])
    links = c['verify'](obj, blob, path)
    for slot, dest in [(entry, main_sort), (recurse, quick)]:
        require(links[slot] == links[dest], 'GOT binding')
        print(hex(slot), '->', links[dest])
    require(c['section'](obj, links[0x7c95f1]) == b'mid > len' ==
            blob[0x7c95f1:0x7c95fa], 'diagnostic')
    for va in [0x64840d0, 0x64840e8]:
        data = c['section'](obj, links[va])
        file, _, _ = c['location'](obj, links[va])
        require(data == blob[va-8192:va-8192+24] and
                file == blob[0x440d59:0x440d59+95], 'Location')
        print(hex(va), data.hex(), file)
    print('functions', len(path), 'bytes', sum(n for _, n, _ in path.values()),
          'fields', sum(len(e) for _, _, e in path.values()))


def main():
    test = D/'boundaries.rs'
    blob = c['inputs']([growth, test, *g['files']], {
        0x64df6b8: 0x1680e80, 0x64df570: 0x16817e0,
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
