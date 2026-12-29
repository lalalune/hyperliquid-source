"""MIT. Single ThinLTO witness for both sides of vote quorum."""
from pathlib import Path
from runpy import run_path
from hashlib import sha256
from tempfile import TemporaryDirectory
import struct

D = Path(__file__).resolve().parent.relative_to(Path.cwd())
base = D.parent/'vote-cleanup/replay.py'
prev = run_path(str(base))
cmd, inputs, verify, call, require, location, section, symbols, relocs = (
    prev[k] for k in 'cmd inputs verify call require location section symbols relocs'.split())
NODE, SHA, STEP, VOTE, POLICY, vote, ADDR, EMPTY, SITE, FREE = (
    prev[k] for k in 'NODE SHA STEP VOTE POLICY vote ADDR EMPTY SITE FREE'.split())
SET, VEC, NEXT, RESERVE, SORT = 0x451db50, 0x3dd4ec0, 0x37c6000, 0x43bd910, 0x436ebb0
MALLOC = ('GOTPCREL', 'je_malloc', 0x64df480)
ERROR = ('GOTPCREL', '12handle_error', 0x64df498)
MEM = ('GOTPCREL', 'memcmp', 0x64dfb50)
UNWRAP = ('GOTPCREL', 'unwrap_failed', 0x64df830)
RESUME = call('_Unwind_Resume', 0x63f0a50)


def prepare(t):
    prev['prepare'](t)
    votes = t/"votes.rs"
    src = votes.read_text(encoding="utf-8")
    require(src.count(".map(|(k, _)| *k)") == 1, "key projection")
    votes.write_text(src.replace(".map(|(k, _)| *k)", ".map(|(k, _)| k).copied()"), encoding="utf-8")
    root = t/'root.rs'
    root.write_text(root.read_text(encoding="utf-8").replace('pub mod quorum_policy', 'mod quorum_policy'), encoding="utf-8")
    # Additional element layouts keep the shared reserve ABI generic.
    with root.open('a') as f:
        for ty in ['u16', 'u32', 'u64', 'u128', 'u8', 'i32', 'i64', 'i16']:
            print('pub fn nonzero_TYPE(w: &[TYPE]) -> Vec<TYPE> { w.iter().copied().filter(|x| *x != 0).collect() }'.replace('TYPE', ty), file=f)
    for name in ('root.rs', 'votes.rs'):
        print(name, sha256((t/name).read_bytes()).hexdigest())


def plans(obj):
    it = [('PC32', '.data.rel.ro', 0x646ebd8), UNWRAP,
          ('PC32', '.data.rel.ro', 0x646aa60), UNWRAP]
    drops = [FREE]*4 + [('PC32', '.data.rel.ro', SITE), UNWRAP]
    syms = symbols(obj)
    second, = [s for s, (_, _, n) in syms.items() if 'map..Iter' in s and n == 316]
    leaf = relocs(obj, syms[second][0])[2][2].split('-')[0]
    return {
        VOTE: ('votes6quorum', 548, [
            call('9from_iter', SET), call('34selected_weight', POLICY),
            call('4drop', ADDR), call('4next', STEP), call('4drop', EMPTY),
            call('4drop', ADDR), RESUME, ('GOTPCREL', 'panic_in_cleanup', 0x64df4c0)]),
        SET: ('BTreeSet', 425, [
            call('SpecFromIter', VEC), MALLOC, call('9bulk_push', 0x3595c90), FREE,
            call('insertion_sort_shift_left', SORT),
            ('GOTPCREL', 'handle_alloc_error', 0x64df490),
            ('GOTPCREL', 'driftsort_main', 0x64e9420), FREE, RESUME]),
        VEC: ('SpecFromIter', 816, [
            call('map..Iter', NEXT), ERROR, MALLOC, call('map..Iter', NEXT),
            call('do_reserve_and_handle', RESERVE), ERROR, FREE, RESUME]),
        NEXT: ('map..Iter', 539, it),
        RESERVE: ('do_reserve_and_handle', 142, [ERROR, call('finish_grow', 0x43bd550), ERROR]),
        SORT: ('insertion_sort_shift_left', 238, [MEM]),
        ADDR: ('4drop', 845, drops), EMPTY: ('4drop', 730, drops),
        STEP: vote['step'](), vote['LEAF']: (leaf, 202, []),
        vote['KV']: ('7into_kv', 19, [('PC32', 'str.', 0x797d20),
                                      ('GOTPCREL', 'panic_nounwind', 0x64e1f18)])}


def check(obj, blob):
    plan = plans(obj)
    links = verify(obj, blob, plan)
    for va in (SITE, 0x646ebd8, 0x646aa60):
        path, _, _ = location(obj, links[va])
        require(path == blob[0x43a956:0x43a956+95] and
                section(obj, links[va]) == blob[va-8192:va-8192+24], 'Location')
    ref, data = prev['nv']['diagnostic'](obj)
    require(ref == links[0x797d20] and data == blob[0x797d20:0x797d20+71], 'diagnostic')
    print('NoVoter diagnostic', data)
    for offset in (0x60, 0x214):
        actual = blob[VEC-4096+offset:VEC-4096+offset+4]
        wrong = struct.pack('<i', 0x2f07b70-VEC-offset-4)
        require(actual != wrong, 'builder substitution')
        print('rejected approvedBuilders iterator', hex(VEC+offset), actual.hex(), wrong.hex())
    print('functions', len(plan), 'bytes', sum(n for _,n,_ in plan.values()),
          'fields', sum(len(e) for _,_,e in plan.values()))


def main():
    blob = inputs([base, *prev['FILES']], {
        0x64df4a0: 0x635de30, SITE: 0x43a956, 0x64df830: 0x1680c10,
        0x64df4c0: 0x1680cab, 0x64df480: 0x6355830, 0x64df490: 0x141e251,
        0x64df498: 0x141e264, 0x64e9420: 0x36fe7d0, 0x646aa60: 0x43a956,
        0x646ebd8: 0x43a956, 0x6475bd8: 0x449efc, 0x64e1f18: 0x1680c90})
    mem, = [l for l in cmd('readelf', '-Wr', NODE).splitlines() if l.startswith('00000000064dfb50 ')]
    require('GLOB_DAT' in mem and 'memcmp@GLIBC_2.2.5' in mem, 'memcmp slot')
    print(mem)
    with TemporaryDirectory(dir='work') as tmp:
        t = Path(tmp).resolve()
        prepare(t)
        obj = prev['build'](t, 'a', 'pic', 70)
        require(obj.read_bytes() == prev['build'](t, 'b', 'pic', 70).read_bytes(), 'repeat')
        print('identical objects', sha256(obj.read_bytes()).hexdigest())
        check(obj, blob)
        prev['tests'](t)
    require(sha256(NODE.read_bytes()).hexdigest() == SHA, 'final digest')


if __name__ == '__main__':
    main()
