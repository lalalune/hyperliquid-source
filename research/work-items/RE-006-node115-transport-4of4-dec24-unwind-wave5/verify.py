#!/usr/bin/env python3
"""Unwind records of the last older transport windows of node #115, from the sources that matched their code.

  verify.py [--self-test] [--rebuild] [--write]     (closure.py of RE-006-node115-transport-unwind-closure-dec24)
"""
import importlib.util
from pathlib import Path
import re
import shutil
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-006-node115-transport-unwind-closure-dec24'))
import closure  # noqa: E402

WI, ROOT = closure.WI, closure.ROOT
WINDOWS = {
    0x4770830: 'ip-pool', 0x154f790: 'ip-pool', 0x47744e0: 'lock-delay', 0x5aac6a0: 'gossip-request',
    0x5a2ead0: 'digest-debug', 0x4771f70: 'site-entry', 0x4783f20: 'alert-save', 0x4773b90: 'alert-save',
    0x47855c0: 'sampler', 0x4785a10: 'getters', 0x232b860: 'two-pass', 0x58238a0: 'two-pass'}


def load(packet, script):
    """A script of an earlier packet as a module."""
    sys.path.insert(0, str(WI / packet))
    try:
        spec = importlib.util.spec_from_file_location(
            f'{packet}_{script}'.replace('-', '_'), WI / packet / f'{script}.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        sys.path.pop(0)


def script(packet, name, env, *words):
    """Run a build script of an earlier packet in its own process, because it reads os.environ."""
    closure.run([sys.executable, '-B', WI / packet / name, *words], dict(env, CARGO_BUILD_JOBS=closure.JOBS))


def pool(out, env):
    script('RE-012-i3911-a-pool', 'rebuild.py', env, out / 'work')
    return [out / 'work/named']


def delay(out, env):
    (out / 'work').mkdir()
    script('RE-012-i3911-a-delay', 'build.py', env, out / 'work')
    return [out / 'work/valid']


def gossip(out, env):
    """rebuild_from_source() of the packet, which compiles its three crates with rustc in a temporary folder."""
    module = load('RE-005-node115-transport-runtime-logic-byte-matches', 'verify')
    for name, text in (('bincode_fork', module.BINCODE_FORK_LIB_RS), ('dep_types', module.DEP_TYPES_RS),
                       ('main', module.NODE_RUNTIME_MAIN_RS)):
        (out / f'{name}.rs').write_text(text, encoding="utf-8")
    common = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3', '-Coverflow-checks=true']
    env = dict(env, RUST_MIN_STACK='16777216')
    for name in ('bincode_fork', 'dep_types'):
        closure.run([*common, f'--crate-name={name}', '--crate-type=rlib', '-Cembed-bitcode=yes',
                     '-o', out / f'lib{name}.rlib', out / f'{name}.rs'], env, out)
    closure.run([*common, '--crate-name=transport_runtime', '--crate-type=bin', '-Clto=thin', '-Ccodegen-units=16',
                 '-Csave-temps', f'--extern=bincode_fork={out}/libbincode_fork.rlib',
                 f'--extern=dep_types={out}/libdep_types.rlib', '-o', out / 'transport_runtime', out / 'main.rs'],
                env, out)
    return [out]


def digest(out, env):
    """The source and flags of the packet that matched 0x2772da0, of which 0x5a2ead0 is an exact copy."""
    packet = WI / 'RE-009-node115-storage-abci-debug-byte-matches'
    flags = ['--edition=2021', '--crate-name=storage_abci_dbg', '-Copt-level=3', '-Coverflow-checks=yes', '-Clto=thin',
             '-Csave-temps']
    closure.run(['rustc', '+1.95.0', *flags, '-o', out / 'probe', packet / 'main.rs'], env, out)
    return [out]


def alert_save(out, env):
    """build.py of RE-012-i3911-alert-save, its early build at level 2 (the
    writer) and its derived build at level 3 (the pretty serializer). The packet cuts savep() out of
    src/net-utils/src/rate_config/file.rs up to the next #[inline(never)]. Two callers of savep() have been added
    between the two since, so the text is cut before the first."""
    base = WI / 'RE-012-i3911-a-savep'
    closure.run(['cargo', '+1.95.0', 'build', '--release', '--locked', '--offline', f'-j{closure.JOBS}',
                 '--manifest-path', base / 'Cargo.toml', '--target-dir', out / 'locked'],
                dict(env, RUSTFLAGS='-Csave-temps'))
    module = load('RE-012-i3911-alert-save', 'build')
    text = module.SRC.read_text(encoding="utf-8")
    added = text.index('/// Persist an alert-config threshold')
    pinned = out / 'file.rs'
    pinned.write_text(text[:added] + text[text.index('#[inline(never)]', added):], encoding="utf-8")
    code = (WI / 'RE-012-i3911-alert-save/build.py').read_text(encoding="utf-8")
    # The same script, reading the shortened copy.
    program = (f"import sys\nsys.path.insert(0, {str(base)!r})\nimport rebuild\nfrom pathlib import Path\n"
               f"rebuild.SRC = Path({str(pinned)!r})\n__file__ = {str(WI / 'RE-012-i3911-alert-save/build.py')!r}\n"
               + code[:code.index("if __name__ == '__main__'")] + f"build(Path({str(out)!r}), 2, True)\nbuild(Path({str(out)!r}), 3, False)\n")
    closure.run([sys.executable, '-B', '-c', program], env)
    return [out / 'early2', out / 'derive3']


TAIL = """
#[inline(never)]
pub fn tail_probe(value: u64) -> u64 {
    value.rotate_left(7)
}
"""


def root(name, out):
    """A copy of a Cargo root of harness/ in the scratch folder."""
    probe = out / 'probe'
    shutil.copytree(HERE / 'harness' / name, probe)
    manifest = probe / 'Cargo.toml'
    manifest.write_text(manifest.read_text(encoding="utf-8").replace('@ROOT@', str(ROOT)), encoding="utf-8")
    return probe


def site_entry(out, env):
    """LLVM pads the last FDE of an object to eight bytes. Ours was padded and #115's is not. TAIL is one more function in
    the same codegen unit, which changes the total size of the other records. The sampler and two-pass do the same."""
    probe = root('site-entry', out)
    (probe / 'lib.rs').write_text((WI / 'RE-012-i3911-rwlock-delay-entry/src/lib.rs').read_text(encoding="utf-8") + TAIL, encoding="utf-8")
    return [closure.cargo(probe, out / 'target', dict(env, RUSTFLAGS='-Csave-temps'))]


def sampler(out, env):
    """sampler-placement/replay.py of RE-012-node115-lz4-timing."""
    deps = closure.cargo(root('sampler', out), out / 'target', env)
    source = WI / 'RE-012-node115-lz4-timing/sampler-placement/sample.rs'
    (out / 'sample.rs').write_text(source.read_text(encoding="utf-8") + TAIL, encoding="utf-8")
    externs = [f'--extern={n}={next(deps.glob(f"lib{n}-*.rlib"))}' for n in ('parking_lot', 'tikv_jemallocator')]
    closure.run(['rustc', '+1.95.0', '--edition=2024', '-O', '--crate-type=lib', '--emit=obj',
                 '-Cllvm-args=-disable-nounwind-inference', f'-Ldependency={deps}', *externs, 'sample.rs',
                 '-o', 'sample.o'], env, out)
    (out / 'objects').mkdir()
    shutil.move(out / 'sample.o', out / 'objects')
    return [out / 'objects']


def getters(out, env):
    """The second probe of RE-012-node115-registry-keys. Here #115 has the padding, so the function is the last one of its
    object. Functions are ordered by symbol: with an eight-letter name its type comes after Traffic."""
    probe = root('getters', out)
    shutil.copytree(ROOT / 'src/net-utils/src', probe / 'net-utils')
    for path in sorted((probe / 'net-utils/tcp').rglob('*.rs')):
        path.write_text(re.sub(r'\bCompression\b', 'CodecUse', path.read_text(encoding="utf-8")), encoding="utf-8")
    flags = '-Csave-temps -Cllvm-args=-inline-threshold=205 -Cllvm-args=-inlinehint-threshold=205'
    env = dict(env, CARGO_TARGET_DIR=str(out / 'target'))
    closure.run(['cargo', '+1.95.0', 'rustc', f'-j{closure.JOBS}', '--offline', '--locked', '--release', '--target',
                 closure.TRIPLE, '--manifest-path', probe / 'Cargo.toml', '--', *flags.split()], env)
    return [out / 'target' / closure.TRIPLE / 'release/deps']


def two_pass(out, env):
    source, common = HERE / 'harness/two-pass', ['rustc', '+1.95.0', '--edition=2024', '-Copt-level=3',
                                                 '-Coverflow-checks=yes', '-L.']
    shim = WI / 'RE-009-i3910-storage-dec24-range-scan/harness/jem_shim.rs'
    for name, path in (('jem_shim', shim), ('two_pass', source / 'lib.rs')):
        closure.run([*common, '--crate-type=rlib', f'--crate-name={name}', path], env, out)
    closure.run([*common, '--crate-name=app', '-Clto=thin', '-Csave-temps',
                 '-Clink-arg=-Wl,--unresolved-symbols=ignore-all', '--extern=jem_shim=libjem_shim.rlib',
                 '--extern=two_pass=libtwo_pass.rlib', source / 'main.rs'], env, out)
    return [out]


HARNESSES = {'ip-pool': pool, 'lock-delay': delay, 'gossip-request': gossip, 'digest-debug': digest,
             'site-entry': site_entry, 'alert-save': alert_save,
             'sampler': sampler, 'getters': getters, 'two-pass': two_pass}

if __name__ == '__main__':
    sys.exit(closure.main(HERE, 'transport', WINDOWS, HARNESSES))
