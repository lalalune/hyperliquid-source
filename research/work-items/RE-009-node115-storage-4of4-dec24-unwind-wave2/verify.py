#!/usr/bin/env python3
"""Unwind records of further storage windows of node #115, rebuilt with their packets' own sources.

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

WI, ROOT, run = closure.WI, closure.ROOT, closure.run
WINDOWS = {
    0x16928b0: 'logic-1', 0x16929b0: 'logic-1', 0x1692ab0: 'logic-1', 0x1696b10: 'logic-1',
    0x1692ca0: 'logic-2', 0x1698c00: 'logic-2', 0x1692ff0: 'logic-3',
    0x2697f20: 'prefix', 0x26990d0: 'keys', 0x2698760: 'archive-index', 0x2698b20: 'archive-index',
    0x2698f40: 'archive-point', 0x2c7f720: 'join-error', 0x38dc850: 'frames', 0x3916360: 'tables',
    0x3916520: 'tables', 0x3d4acf0: 'tables', 0x3d4b410: 'tables', 0x44681e0: 'restore', 0x57c42d0: 'hub-owner',
    0x5b57860: 'forward'}

# LLVM pads the last FDE of an object to eight bytes. Where only that differs, the harness gets one more function, which
# changes the size of the other records: BOX has a longer record than LEAF. The code of the window does not change.
BOX = '\n#[inline(never)]\npub fn tail_probe(a: Box<u64>) -> u64 {\n    *a ^ 1\n}\n'
LEAF = BOX.replace('Box<u64>', 'u64').replace('*a', 'a')
LINK = [f'-Clinker={closure.LINKER}', '-Clink-arg=-Wl,--unresolved-symbols=ignore-all']


def with_probe(text, probe, path=''):
    """The source with the probe before main, which keeps it alive; path: the module that has it already."""
    closure.require(text.count('fn main() {') == 1, 'one main')
    keep = f"std::hint::black_box({path}tail_probe as fn({'Box<u64>' if 'Box<' in probe else 'u64'}) -> u64);"
    return text.replace('fn main() {', ('' if path else probe) + f'fn main() {{\n    {keep}')


def absolute(text):
    """Relative paths of a source or manifest that is copied to the scratch folder."""
    text = text.replace('../../../../../', f'{ROOT}/').replace('../../../src/', f'{ROOT}/src/')
    return text.replace('../../../', f'{WI}/').replace('@ROOT@', str(ROOT))


def only(folder, name):
    found = sorted(Path(folder).glob(f'lib{name}-*.rlib'))
    closure.require(len(found) == 1, f'one {name} rlib in {folder}')
    return found[0]


def externs(deps, *names):
    """The crates, and the folder of the host's procedural macros that they name."""
    return [f'-Ldependency={deps}', f'-Ldependency={deps.parents[2]}/release/deps',
            *(f'--extern={n}={only(deps, n)}' for n in names)]


def rustc(folder, env, *words):
    run(['rustc', '+1.95.0', '-Copt-level=3', '-Coverflow-checks=yes', *words], env, folder)


def crate(name, **more):
    return lambda out, env: [closure.cargo(HERE / 'harness' / name, out, dict(env, **more))]


def allocator(folder):
    text = (WI / 'RE-009-node115-abci-root-node-drop/probe.rs').read_text(encoding="utf-8").split('use std::io')[0]
    (folder / 'allocator.rs').write_text(text, encoding="utf-8")


def tables(out, env):
    """build.sh of RE-009-i3910-checkpoint-scans, -contract-decoder and -contract-encoder over one set of crates."""
    deps = closure.cargo(HERE / 'harness/tables', out / 'deps', env)
    base = externs(deps, 'revm_bytecode', 'serde', 'rmp_serde', 'tikv_jemallocator', 'base64', 'rocksdb')
    batch = [*base, *externs(deps, 'rayon', 'node115_abci')]
    final = ['--edition=2021', '-Ccodegen-units=8', '-Clto=thin', '-Csave-temps', '--crate-name=probe', *LINK]
    folders = [out / n for n in ('account', 'contract', 'decoder', 'encoder')]
    for folder in folders:
        folder.mkdir()
    scans = WI / 'RE-009-i3910-checkpoint-scans'
    for folder, probe in zip(folders, (BOX.replace('^', '+'), LEAF)):
        (folder / 'main.rs').write_text(with_probe((scans / 'main.rs').read_text(encoding="utf-8"), probe), encoding="utf-8")
        cfg = ['--cfg', folder.name]
        rustc(folder, env, '--edition=2021', *cfg, *base, '-Ccodegen-units=16', '-Cembed-bitcode=yes',
              '--crate-name=rows', '--crate-type=rlib', scans / 'rows.rs', '-o', folder / 'librows.rlib')
        rustc(folder, env, *final, *cfg, *batch, f'--extern=rows={folder}/librows.rlib', folder / 'main.rs',
              '-o', folder / 'probe')
    folder = out / 'decoder'
    text = (WI / 'RE-009-i3910-contract-decoder/main.rs').read_text(encoding="utf-8")
    (folder / 'main.rs').write_text(with_probe(text, BOX), encoding="utf-8")
    shutil.copy(WI / 'RE-009-i3910-slot-scan-match/rowerror.rs', folder)
    rustc(folder, env, *final, *batch, folder / 'main.rs', '-o', folder / 'probe')
    folder = out / 'encoder'
    allocator(folder)
    text = (WI / 'RE-009-i3910-contract-encoder/code.rs').read_text(encoding="utf-8")
    (folder / 'code.rs').write_text(text + BOX.replace('#[inline(never)]', '#[no_mangle]'), encoding="utf-8")
    rustc(folder, env, '--edition=2021', '-Ccodegen-units=16', '-Clto=thin', '-Csave-temps', '--crate-type=staticlib',
          '-Cllvm-args=-inline-threshold=160', '--cfg', 'explicit',
          *externs(deps, 'alloy_primitives', 'revm_bytecode', 'serde', 'rmp_serde'), folder / 'code.rs',
          '-o', folder / 'libcode.a')
    return folders


def frames(out, env):
    """build.sh of RE-009-i3910-journal-frames, its contract record."""
    deps, folder = closure.cargo(HERE / 'harness/frames', out / 'deps', env), out / 'contract'
    source, common = WI / 'RE-009-i3910-journal-frames', ['--edition=2024', '-Ccodegen-units=16']
    folder.mkdir()
    allocator(folder)
    text = (source / 'frame.rs').read_text(encoding="utf-8")
    (folder / 'frame.rs').write_text(text + LEAF.replace('#[inline(never)]', '#[unsafe(no_mangle)]'), encoding="utf-8")
    rustc(folder, env, *common, '--crate-type=rlib', '-Clinker-plugin-lto', source / 'lf.rs',
          '-o', folder / 'liblf.rlib')
    rustc(folder, env, *common, '-Clto=thin', '-Csave-temps', '-Cllvm-args=-inline-threshold=160', '--cfg', 'contract',
          *externs(deps, 'chrono', 'node115_base', 'serde', 'alloy_primitives', 'serde_json', 'revm_bytecode'),
          f'--extern=lf={folder}/liblf.rlib', '--crate-type=staticlib', folder / 'frame.rs',
          '-o', folder / 'libframe.a')
    return [folder]


def forward(out, env):
    """build.sh of RE-009-i3910-archive-forward: three 248-byte routes and the 176-byte output writer."""
    deps = closure.cargo(WI / 'RE-004-node115-schedule-request', out / 'deps', env)
    text = (WI / 'RE-004-event-route-115/forward.rs').read_text(encoding="utf-8")
    text = text.replace('[u64; 32]', '[u64; 22]').replace('sink: [0; 32]', 'sink: [0; 22]')
    (out / 'forward.rs').write_text(with_probe(text, BOX), encoding="utf-8")
    rustc(out, env, '--crate-name=route', '--edition=2024', '-Ccodegen-units=16', '-Clto=thin',
          '-Cllvm-args=-threads=1', '-Csave-temps', '-Cembed-bitcode=yes', *externs(deps, 'chrono'), LINK[0],
          out / 'forward.rs', '-o', out / 'route')
    return [out]


def logic(packet, name, rename=None):
    """The workspace that this packet's verify.py writes, with its embedded sources."""
    def build(out, env):
        spec = importlib.util.spec_from_file_location(name, WI / packet / 'verify.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        probe = out / 'probe'
        shutil.copytree(HERE / 'harness/logic', probe)
        (probe / 'Cargo.toml').write_text(absolute((probe / 'Cargo.toml').read_text(encoding="utf-8")), encoding="utf-8")
        for part, text in (('base_crate', module.BASE_RS), ('logic', module.LIB_RS), ('app', module.MAIN_RS)):
            text = text.replace(f'{name}::', 'logic::')
            if rename:
                text = text.replace(*rename)
            (probe / part / 'src').mkdir()
            (probe / part / 'src' / ('main.rs' if part == 'app' else 'lib.rs')).write_text(text, encoding="utf-8")
        return [closure.cargo(probe, out / 'target', env)]
    return build


def archive(patch, strip, probe_packet, features):
    """A probe over a copy of src/node115-db/archive-block with the patch of the packet that matched the window."""
    def build(out, env):
        root, source = out / 'probe', ROOT / 'src/node115-db/archive-block'
        shutil.copytree(HERE / 'harness/archive', root)
        manifest = absolute((root / 'Cargo.toml').read_text(encoding="utf-8"))
        (root / 'Cargo.toml').write_text(manifest.replace('"archive-index"', features), encoding="utf-8")
        shutil.copytree(source, root / 'archive-block')
        run(['patch', '-s', strip, '-d', root / 'archive-block', '-i', WI / patch], env)
        text = (root / 'archive-block/Cargo.toml').read_text(encoding="utf-8").split('[patch.crates-io]')[0].replace('[workspace]', '')
        text = re.sub(r'path = "(\.\.[^"]*)"', lambda m: f'path = "{(source / m[1]).resolve()}"', text)
        (root / 'archive-block/Cargo.toml').write_text(text, encoding="utf-8")
        (root / 'probe.rs').write_text(absolute((WI / probe_packet / 'probe.rs').read_text(encoding="utf-8")), encoding="utf-8")
        return [closure.cargo(root, out / 'target', env)]
    return build


def hub_owner(out, env):
    """RE-009-i3910-evm-hub-owners, with the probe in the module of the window and jemalloc only declared."""
    source, root = WI / 'RE-009-i3910-evm-hub-owners', out / 'probe'
    shutil.copytree(HERE / 'harness/hub-owner', root)
    text = (source / 'Cargo.toml').read_text(encoding="utf-8").replace('path = "owner"', f'path = "{source}/owner"')
    text = re.sub(r'(tikv-jemalloc-sys = .*path = ")[^"]+', rf'\g<1>{WI}/RE-012-node115-tcp-write-polls/sys', text)
    (root / 'Cargo.toml').write_text(absolute(text), encoding="utf-8")
    old = '../../../src/node115-db/src/owned_db_home/evm_directories.rs'
    text = (source / 'lib.rs').read_text(encoding="utf-8")
    closure.require(old in text, 'module path')
    (root / 'lib.rs').write_text(text.replace(old, 'directories.rs'), encoding="utf-8")
    (root / 'directories.rs').write_text((ROOT / old.removeprefix('../../../')).read_text(encoding="utf-8") + LEAF, encoding="utf-8")
    text = with_probe((source / 'main.rs').read_text(encoding="utf-8"), LEAF, 'evm_hub_owners::directories::')
    (root / 'main.rs').write_text(text, encoding="utf-8")
    return [closure.cargo(root, out / 'target', env)]


def keys(out, env):
    """The program of RE-009-node115-block-table-keys with a probe."""
    root = out / 'probe'
    shutil.copytree(HERE / 'harness/keys', root)
    (root / 'Cargo.toml').write_text(absolute((root / 'Cargo.toml').read_text(encoding="utf-8")), encoding="utf-8")
    text = absolute((WI / 'RE-009-node115-block-table-keys/keys.rs').read_text(encoding="utf-8"))
    (root / 'keys.rs').write_text(with_probe(text, LEAF), encoding="utf-8")
    return [closure.cargo(root, out / 'target', env)]


def prefix(out, env):
    """check.sh of RE-009-node115-block-reader-prefix: only the final crate is compiled at level 2."""
    run(['cargo', '+1.95.0', 'rustc', f'-j{closure.JOBS}', '--offline', '--locked', '--release', '--manifest-path',
         HERE / 'harness/prefix/Cargo.toml', '--target', closure.TRIPLE, '--bin', 'block-reader-prefix', '--',
         '-Copt-level=2'], dict(env, CARGO_TARGET_DIR=str(out)))
    return [out]


def restore(out, env):
    """RE-009-node115-restore-mode-dispatch with a probe, over the root of the second storage data wave."""
    source, root = WI / 'RE-009-node115-restore-mode-dispatch', out / 'probe'
    shutil.copytree(WI / 'RE-009-node115-storage-4of4-dec24-data-wave2/harness/restore-mode-dispatch', root)
    text = (root / 'Cargo.toml').read_text(encoding="utf-8").replace('../../../RE-009-node115-restore-mode-dispatch/', '')
    (root / 'Cargo.toml').write_text(absolute(text), encoding="utf-8")
    for path in source.glob('*.rs'):
        text = absolute(path.read_text(encoding="utf-8"))
        (root / path.name).write_text(with_probe(text, BOX) if path.name == 'hub.rs' else text, encoding="utf-8")
    return [closure.cargo(root, out / 'target', env)]


HARNESSES = {
    'tables': tables, 'frames': frames, 'forward': forward, 'hub-owner': hub_owner, 'keys': keys, 'prefix': prefix,
    'restore': restore,
    # The inlining threshold is that of check.sh of RE-009-node115-archive-join-error.
    'join-error': crate('join-error', RUSTFLAGS='-Cllvm-args=-inline-cold-callsite-threshold=100'),
    # Functions of an object are ordered by symbol. The new name makes the window's function the last, as in #115.
    'logic-1': logic('RE-009-node115-storage-abci-logic-byte-matches', 'db_abci_logic',
                     ('checkpoint_dir_for_height', 'dir_for_h')),
    'logic-2': logic('RE-009-node115-storage-abci-logic-wave2-byte-matches', 'storage_abci_w2'),
    'logic-3': logic('RE-009-node115-db-cgu-logic-byte-matches', 'db_cgu_logic'),
    'archive-index': archive('RE-009-i3910-archive-number/lookup.patch', '-p0',
                             'RE-009-node115-archive-index-read', '"archive-index"'),
    'archive-point': archive('RE-009-node115-point-reader-shape/point-match.patch', '-p4',
                             'RE-009-node115-archive-admission', '"native"'),
}

if __name__ == '__main__':
    sys.exit(closure.main(HERE, 'storage', WINDOWS, HARNESSES))
