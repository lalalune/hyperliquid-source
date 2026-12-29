"""MIT. Follow the second vote iterator into both concrete helper bodies."""
from pathlib import Path
from hashlib import sha256
from runpy import run_path
from tempfile import TemporaryDirectory

D = Path(__file__).resolve().parent.relative_to(Path.cwd())
vote = run_path(str(D.parent/'vote-inputs/replay.py'))
V, BASE, NODE, SHA, STEP, KV, LEAF, VOTE, POLICY = (
    vote[k] for k in 'D BASE NODE SHA STEP KV LEAF VOTE POLICY'.split())
build, inputs, verify, step, call, cmd, require, section, relocs, symbols, location = (
    vote[k] for k in 'build inputs verify step call cmd require section relocs symbols location'.split())
TYPE = D/'hard_quorum_policy.rs'
MSG = 0x797d20


def compile_pair(folder):
    folder.mkdir()
    lib = folder/'libhard_quorum_policy.rlib'
    cmd('rustc', '--edition=2024', '--crate-type=rlib', '-O', TYPE, '-o', lib)
    return build(folder/'vote', folder.parent/'root.rs',
                 (f'--remap-path-prefix={folder.parent}=work/nv3926',
                  '--extern', f'hard_quorum_policy={lib}'))


def diagnostic(obj):
    syms = symbols(obj)
    name, = [k for k, (_, _, n) in syms.items() if '7into_kv' in k and n == 19]
    expr = relocs(obj, syms[name][0])[0][2]
    ref = expr.split('-')[0]
    sec, off, length = syms[ref]
    return ref, section(obj, sec)[off:off+length]


def main():
    blob = inputs([TYPE, V/'replay.py', V/'root.rs', V/'votes.rs', vote['CALLER'],
                   BASE/'src/l1_map.rs'], {0x64e1f18: 0x1680c90, 0x64df830: 0x1680c10,
                   0x646aa60: 0x43a956, 0x646ebd8: 0x43a956, 0x64df4c0: 0x1680cab})
    with TemporaryDirectory(dir='work') as tmp:
        t = Path(tmp).resolve()
        # Keep every map, iterator and predicate unchanged. Only the empty key changes.
        old = '#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]\npub enum Never {}'
        src = (V/'votes.rs').read_text(encoding="utf-8")
        require(src.count(old) == 1, 'key definition')
        (t/'votes.rs').write_text(src.replace(old, 'use hard_quorum_policy::NoVoter as Never;'), encoding="utf-8")
        root = (V/'root.rs').read_text(encoding="utf-8").replace('../../../../src/', '../../src/').replace(
            '../../RE-001-', '../../research/work-items/RE-001-')
        (t/'root.rs').write_text(root, encoding="utf-8")
        obj = compile_pair(t/'a')
        require(obj.read_bytes() == compile_pair(t/'b').read_bytes(), 'repeat')
        print('identical objects', sha256(obj.read_bytes()).hexdigest())
        syms = symbols(obj)
        it, = [s for s, (_, _, n) in syms.items() if 'map..Iter' in s and n == 316]
        edge = relocs(obj, syms[it][0])[2][2].split('-')[0]
        require('14next_leaf_edge' in edge, 'leaf selection')
        plans = {
            VOTE: ('votes6quorum', 548, [
                call('9from_iter', 0x451db50), call('34selected_weight', POLICY),
                call('4drop', 0x392ea10), call('4next', STEP), call('4drop', 0x3935fe0),
                call('4drop', 0x392ea10), call('_Unwind_Resume', 0x63f0a50),
                ('GOTPCREL', 'panic_in_cleanup', 0x64df4c0)]),
            STEP: step(), LEAF: (edge, 202, []),
            KV: ('7into_kv', 19, [('PC32', 'str.', MSG),
                                  ('GOTPCREL', 'panic_nounwind', 0x64e1f18)])}
        links = verify(obj, blob, plans)
        for va in (0x646aa60, 0x646ebd8):
            path, _, _ = location(obj, links[va])
            require(path == blob[0x43a956:0x43a956+95] and
                    section(obj, links[va]) == blob[va-8192:va-8192+24], 'Location')
        ref, data = diagnostic(obj)
        expected = blob[MSG:MSG+71]
        print(hex(MSG), expected.hex(), data.hex(), data.decode())
        require(ref == links[MSG] and data == expected, 'compiler diagnostic')
        _, wrong = diagnostic(build(t/'negative', V/'root.rs'))
        print('rejected local enum', len(wrong), wrong.decode())
        require(len(wrong) == 56 and wrong != expected, 'local enum')
        for i in range(len(data)):
            bad = bytearray(expected)
            bad[i] ^= 1
            require(data != bad, 'message mutation')
        print('rejected', len(data), 'single-byte message changes')
        cmd('rustc', '--edition=2024', '--test', '--crate-name=node115_base',
            '-O', '-Coverflow-checks=yes', '--extern',
            f'hard_quorum_policy={t}/a/libhard_quorum_policy.rlib',
            t/'root.rs', '-o', t/'tests')
        print(cmd(t/'tests', '--test-threads=1').split('finished in')[0].rstrip())
    require(sha256(NODE.read_bytes()).hexdigest() == SHA, 'final digest')


if __name__ == '__main__':
    main()
