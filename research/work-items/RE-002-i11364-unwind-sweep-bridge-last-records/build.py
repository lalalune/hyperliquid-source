#!/usr/bin/env python3
"""build.py OUT [CASE...]: compile the packets behind steps.tsv again, each with one more function after the one in question.

LLVM pads the last unwind record of an object to 8 bytes and the others to 4. Every case works on a copy of its packet below OUT (the rest of this repository
is linked into the copy), adds the function named in CASES and compiles with the flags of the packet. OUT must be new or empty. Nothing built is run.
Then: verify.py --objects OUT
"""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = Path('research/work-items')
sys.path.insert(0, str(ROOT / ITEMS / 'RE-011-i3917-bridge-json-release'))
import stage  # noqa: E402

CAST = '\n/// Not in #115: it only comes after the others, so that none of them has the last unwind record.\n'
PLAIN = lambda text: text + stage.TAIL  # noqa: E731
METHOD = lambda text: text + CAST + 'impl Owner {\n    #[no_mangle]\n    pub fn zz_last(&self) -> u64 {\n        self.balance\n    }\n}\n'  # noqa: E731
SECOND = lambda text: text.replace('#[cfg(test)]\nmod tests', CAST.lstrip() + '''#[unsafe(no_mangle)]
pub fn other_names(paths: BTreeSet<String>) -> BTreeSet<String> {
    paths.into_iter().map(|path| path.trim().to_string()).collect()
}

#[cfg(test)]
mod tests''')  # noqa: E731
SPLIT = 'bridge_w7_harness/'


def flags(packet):
    """The FLAGS list of a packet's verify.py."""
    text, names = (ROOT / ITEMS / packet / 'verify.py').read_text(encoding="utf-8"), {}
    exec(re.search(r'^FLAGS = \[.*?\]', text, re.S | re.M).group(0), names)
    return names['FLAGS']


def unwinding(text):
    """The edit of unwinding_callee.py: the stand-in for the vote insert 0x368d380 may unwind, as in #115."""
    script, names = (ROOT / ITEMS / 'RE-011-i3917-bridge-unwind-objects/unwinding_callee.py').read_text(encoding="utf-8"), {}
    exec(script[script.index('OLD = '):script.index('work, out')], names)
    if text.count(names['OLD']) != 1:
        raise SystemExit('build: insert_vote not found once')
    return PLAIN(text.replace(names['OLD'], names['NEW']))


# case: packet, {file: edit}, how: None = the packet's own verify.py, else (folder, cargo arguments, rustc flags). Files under src/bridge/ are those of this repository.
B, D = 'RE-011-node115-bridge-identity-batch-', 'RE-011-i3917-bridge-'
CASES = {
    'names': (D + 'file-name-set', {'probe.rs': SECOND}, ('', ['--lib'], flags(D + 'file-name-set'))),
    'prune': (D + 'prune-epoch-votes', {'probe.rs': PLAIN}, None),
    'finish': (D + 'deposit-finish', {'probe.rs': METHOD}, ('', ['--lib'], flags(D + 'deposit-finish'))),
    'set-sign': (D + 'validator-set-sign', {'probe.rs': PLAIN}, None),
    'withdrawal-sign': (D + 'withdrawal-sign', {'probe.rs': PLAIN}, None),
    'update': (B + '7', {'probe.rs': PLAIN}, None),
    'withdraw': (B + '1', {'probe.rs': PLAIN}, None),
    'agent': (B + '3', {'probe.rs': PLAIN}, None),
    'decision': (D + 'deposit-decision', {'src/main.rs': unwinding}, ('', [], ['-Csave-temps'])),
    'set': (B + '17', {
        'src/bridge/src/finalize_set.rs': lambda s: s + CAST + '#[inline(never)]\npub fn zz_last<S: SetFinalizationStore>(history: &S::History) -> u64 {\n    S::active_epoch(history) ^ 0x5a\n}\n',
        'probe.rs': lambda s: s + '\n#[no_mangle]\npub static ZZ_LAST: fn(&History) -> u64 = bridge::finalize_set::zz_last::<Owner>;\n'}, ('', ['--lib'], flags(B + '17'))),
    'split': (D + 'fde-wave7', {
        SPLIT + 'base_stub/src/lib.rs': lambda s: s + CAST + 'impl<K, V> L1Map<K, V> {\n    #[inline(never)]\n    pub fn zz_lastly(&self) -> bool {\n        matches!(self, L1Map::Small(_))\n    }\n}\n',
        SPLIT + 'main_stub/src/bin/w7_split.rs': lambda s: s + '\n#[used]\nstatic ZZ_LAST: fn(&L1Map<u64, Entry40>) -> bool = L1Map::zz_lastly;\n'},
        (SPLIT, ['-p', 'main_stub', '--bin', 'w7_split'], ['-Ccodegen-units=16', '-Cllvm-args=-inline-threshold=225', '-Cllvm-args=-import-instr-limit=72', '-Csave-temps'])),
    'set-update': ('RE-011-node115-agy-bridge-batch1', {}, 'rustc'),  # the unchanged source: its record needs no other function
}


def staged(out, packet, edits):
    """A copy of the packet's committed files in a tree of links to this repository."""
    tree = out / 'tree'
    stage.link_tree(tree, ITEMS / packet)
    folder = tree / ITEMS / packet
    for link in list(folder.iterdir()):
        link.unlink()
    for name in subprocess.run(['git', 'ls-files', '.'], cwd=ROOT / ITEMS / packet, check=True, capture_output=True, text=True).stdout.split():
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / ITEMS / packet / name, folder / name)
    for name, edit in edits.items():
        path = folder / name
        if name.startswith('src/bridge/'):
            stage.link_tree(tree, Path(name).parent)
            path = tree / name
        old = path.read_text(encoding="utf-8")
        new = edit(old)
        if new == old:
            raise SystemExit('build: %s not changed' % name)
        path.unlink()
        path.write_text(new, encoding="utf-8")
    return folder


def run(command, folder, log):
    r = subprocess.run([str(c) for c in command], cwd=folder, capture_output=True, text=True, env=dict(os.environ, CARGO_INCREMENTAL='0'))
    log.write_text(r.stdout + r.stderr, encoding="utf-8")
    return r.returncode


def build(out, case):
    packet, edits, how = CASES[case]
    out = out / case
    out.mkdir(parents=True)
    folder, log = staged(out, packet, edits), out / 'log'
    if how is None:  # keep.py keeps the objects; the packet's own verdict is not used, because the registry is not part of the copy
        code = run([sys.executable, '-B', ROOT / ITEMS / 'RE-011-i3917-bridge-unwind-objects/keep.py', out / 'keep', out / 'objects', folder / 'verify.py'], out / 'tree', log)
    elif how == 'rustc':
        command = ['rustc', '+1.95.0', '--edition=2024', '--crate-type=rlib', '-Copt-level=3', '-Coverflow-checks=yes', '-Crelocation-model=pic']
        code = run(command + ['--crate-name=dep', 'dep.rs', '-o', out / 'libdep.rlib'], folder / 'vsu', log) or run(
            command + ['--crate-name=vsu', '--cfg', 'jemalloc_shim', '--extern', 'dep=%s' % (out / 'libdep.rlib'), '--emit=obj', 'vsu.rs', '-o', out / 'vsu.o'], folder / 'vsu', log)
    else:
        inner, cargo, rustc = how
        code = run(['cargo', '+1.95.0', 'rustc', '-q', '-j4', '--offline', '--locked', '--release', *cargo, '--target-dir', out / 'target', '--', *rustc], folder / inner, log)
    return case, code


def main(argv):
    if not argv:
        raise SystemExit(__doc__)
    out = Path(argv[0]).resolve()
    if out.exists() and any(out.iterdir()) and len(argv) == 1:
        raise SystemExit('build: %s is not empty' % out)
    with ThreadPoolExecutor(4) as pool:
        for case, code in pool.map(lambda c: build(out, c), argv[1:] or CASES):
            print(case, 'built' if code == 0 else 'exit %s, see %s/log' % (code, case))


if __name__ == '__main__':
    main(sys.argv[1:])
