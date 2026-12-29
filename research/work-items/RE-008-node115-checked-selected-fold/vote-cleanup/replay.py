"""MIT. Compare the two concrete drops reached from checked quorum."""
from pathlib import Path
from runpy import run_path
from tempfile import TemporaryDirectory
from hashlib import sha256

D = Path(__file__).resolve().parent.relative_to(Path.cwd())
nv = run_path(str(D.parent/'no-voter-edge/replay.py'))
V, TYPE, BASE, NODE, SHA, STEP, VOTE, POLICY, vote = (
    nv[k] for k in 'V TYPE BASE NODE SHA STEP VOTE POLICY vote'.split())
cmd, inputs, verify, call, require, location, section, symbols, relocs = (
    nv[k] for k in 'cmd inputs verify call require location section symbols relocs'.split())
ADDR, EMPTY, SITE = 0x392ea10, 0x3935fe0, 0x646ebc0
FREE = ('GOTPCREL', 'je_sdallocx', 0x64df4a0)
FILES = [D/'top.rs', TYPE, V/'replay.py', V/'votes.rs', V/'root.rs',
         vote['CALLER'], BASE/'src/l1_map.rs']


def prepare(t):
    old = '#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]\npub enum Never {}'
    src = (V/'votes.rs').read_text(encoding="utf-8")
    require(src.count(old) == 1, 'enum')
    (t/'votes.rs').write_text(src.replace(old, 'use hard_quorum_policy::NoVoter as Never;'), encoding="utf-8")
    root = (V/'root.rs').read_text(encoding="utf-8").replace('../../../../src/', '../../src/').replace(
        '../../RE-001-', '../../research/work-items/RE-001-')
    (t/'root.rs').write_text(root, encoding="utf-8")
    cmd('rustc', '--edition=2024', '--crate-type=rlib', '-O', TYPE,
        '-o', t/'libhard_quorum_policy.rlib')


def build(t, name, model='pie', limit=70):
    out = t/name
    out.mkdir()
    flags = ['rustc', '--edition=2024', '-O', '-Coverflow-checks=yes',
             '-Crelocation-model='+model, '-Ccodegen-units=5',
             f'--remap-path-prefix={t}=work/collector3926']
    cmd(*flags, '--crate-type=rlib', '--crate-name=node115_base',
        '--extern', f'hard_quorum_policy={t}/libhard_quorum_policy.rlib',
        t/'root.rs', '-o', out/'libnode115_base.rlib')
    cmd(*flags, '--crate-type=staticlib', '-Clto=thin',
        f'-Cllvm-args=-import-instr-limit={limit}', '--extern',
        f'node115_base={out}/libnode115_base.rlib', '-L', t, D/'top.rs', '-o', out/'libtop.a')
    members = [m for m in cmd('ar', 't', out/'libtop.a').splitlines()
               if 'node115_base.' in m and m.endswith('.o')]
    require(bool(members), 'members')
    cmd('ar', 'x', 'libtop.a', *members, cwd=out)
    cmd('ld', '-r', *sorted(members), '-o', 'combined', cwd=out)
    return out/'combined'


def tests(t):
    cmd('rustc', '--edition=2024', '--test', '--crate-name=node115_base',
        '-O', '-Coverflow-checks=yes', '--extern',
        f'hard_quorum_policy={t}/libhard_quorum_policy.rlib',
        t/'root.rs', '-o', t/'tests')
    print(cmd(t/'tests', '--test-threads=1').split('finished in')[0].rstrip())


def main():
    blob = inputs(FILES, {0x64df4a0: 0x635de30, SITE: 0x43a956,
                          0x64df830: 0x1680c10, 0x64df4c0: 0x1680cab})
    drops = [FREE]*4 + [('PC32', '.data.rel.ro', SITE),
                        ('GOTPCREL', 'unwrap_failed', 0x64df830)]
    plans = {
        VOTE: ('votes6quorum', 548, [
            call('9from_iter', 0x451db50), call('34selected_weight', POLICY),
            call('4drop', ADDR), call('4next', STEP), call('4drop', EMPTY),
            call('4drop', ADDR), call('_Unwind_Resume', 0x63f0a50),
            ('GOTPCREL', 'panic_in_cleanup', 0x64df4c0)]),
        ADDR: ('4drop', 845, drops), EMPTY: ('4drop', 730, drops)}
    with TemporaryDirectory(dir='work') as tmp:
        t = Path(tmp).resolve()
        prepare(t)
        obj = build(t, 'a')
        require(obj.read_bytes() == build(t, 'b').read_bytes(), 'repeat')
        print('identical objects', sha256(obj.read_bytes()).hexdigest())
        links = verify(obj, blob, plans)
        path, _, _ = location(obj, links[SITE])
        require(path == blob[0x43a956:0x43a956+95] and
                section(obj, links[SITE]) == blob[SITE-8192:SITE-8192+24], 'Location')
        print('matched shared Location and path')
        tests(t)
    require(sha256(NODE.read_bytes()).hexdigest() == SHA, 'final digest')


if __name__ == '__main__':
    main()
