#!/usr/bin/env python3
"""Unwind records of further storage windows of node #115, rebuilt with their packets' own sources.

  verify.py [--self-test] [--rebuild] [--write]     (closure.py of RE-006-node115-transport-unwind-closure-dec24)
"""
from contextlib import nullcontext
import importlib.util
import os
from pathlib import Path
import re
import shutil
import sys
from types import SimpleNamespace

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-006-node115-transport-unwind-closure-dec24'))
import closure  # noqa: E402

WI, ROOT, run = closure.WI, closure.ROOT, closure.run
WINDOWS = {
    0x1696780: 'owned-dir', 0x2702d20: 'snapshot-fold', 0x3d56240: 'slot-release', 0x3da4c20: 'slot-vector',
    0x3d09a90: 'route-writer', 0x23378b0: 'snapshot', 0x582c300: 'snapshot',
    0x15b58c0: 'listing', 0x15b59e0: 'listing', 0x15b5b00: 'listing', 0x1541040: 'listing', 0x150d100: 'listing',
    0x1691e20: 'rocks', 0x16957a0: 'rocks', 0x169b590: 'rocks', 0x37befd0: 'rocks', 0x3d5ed10: 'rocks',
    0x5c3f000: 'rocks', 0x58287c0: 'write', 0x231bc30: 'projection', 0x35bfa90: 'tree',
    0x1696120: 'adhoc', 0x2e4b3d0: 'join', 0x2b16f30: 'point'}


def staged(source, root):
    """Copy a Cargo root and reach the repository through the link `repo` in it. Cargo hashes the paths of crates
    below the workspace root relative to that root, so the symbol hashes, which order the functions of an object, do
    not depend on the place of the checkout."""
    shutil.copytree(source, root)
    (root / 'repo').symlink_to(ROOT)
    for path in sorted(root.rglob('Cargo.toml')):
        folder = path.parent.relative_to(root)
        path.write_text(linked(path.read_text(), source / folder, source, len(folder.parts)))
    text = (root / 'Cargo.toml').read_text()
    closure.require(text.count('[workspace]\n') == 1, f'{source}: one workspace')
    (root / 'Cargo.toml').write_text(text.replace('[workspace]\n', '[workspace]\nexclude = ["repo"]\n'))
    return root


def linked(text, folder, source, depth):
    """The paths of a manifest in `folder` that leave `source`, through the link that is `depth` levels up."""
    def place(match):
        path = Path(os.path.normpath(folder / match[1]))
        if path.is_relative_to(source):
            return match[0]
        return f'path = "{"../" * depth}repo/{path.relative_to(ROOT)}"'
    return re.sub(r'path = "([^"]+)"', place, text)


def cargo(name, out, env):
    return closure.cargo(staged(HERE / 'harness' / name, out / 'root'), out / 'deps', env)


def script(path, folder):
    """A packet's script, whose build() compiles in a temporary folder. Give it one that stays."""
    spec = importlib.util.spec_from_file_location(path.replace('-', '_').replace('/', '_'), WI / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    folder.mkdir()
    module.tempfile = SimpleNamespace(TemporaryDirectory=lambda: nullcontext(str(folder)))
    return module


def owned_dir(out, env):
    script('RE-009-node115-agy-storage-owned-dir-drop/verify.py', out / 'build').build_once()
    return [out / 'build']


def snapshot_fold(out, env):
    module = script('RE-005-node115-storage-snapshot-fold/rebuild.py', out / 'build')
    module.build(module.HERE / 'harness', module.FOLD)
    return [out / 'build']


def rustc(folder, env, *words):
    run(['rustc', '+1.95.0', '-Coverflow-checks=yes', *words], env, folder)


def slot(packet, kind, *files, cfg=()):
    """build.sh of the slot packets: one static library with four codegen units."""
    def build(out, env):
        for name in files:
            shutil.copy(WI / packet / name, out)
        text = (WI / 'RE-009-node115-abci-root-node-drop/probe.rs').read_text().split('use std::io')[0]
        (out / 'allocator.rs').write_text(text)
        with (out / 'probe.rs').open('a') as probe:
            probe.write(tail(kind, '#[no_mangle]'))
        rustc(out, env, '--edition=2021', '--crate-type=staticlib', '-Copt-level=3', '-Ccodegen-units=4', '-Clto=thin',
              '-Csave-temps', f'--target={closure.TRIPLE}', *cfg, 'probe.rs', '-o', out / 'libprobe.a')
        return [out]
    return build


UNUSED = ('cc = ', 'find-msvc-tools = ', 'shlex = ')


def route_writer(out, env):
    """The probe of the route writer packet, with jemalloc only declared; the lock file lacks its C build tools."""
    root = staged(WI / 'RE-001-node115-rust-core-p06-route-writer-option-drop/probe', out / 'root')
    text, count = re.subn(r'(tikv-jemalloc-sys = .*path = ")[^"]+',
                          r'\g<1>repo/research/work-items/RE-012-node115-tcp-write-polls/sys',
                          (root / 'Cargo.toml').read_text())
    closure.require(count == 1, 'one jemalloc patch')
    text = ''.join(line for line in text.splitlines(True) if not line.startswith(UNUSED))
    (root / 'Cargo.toml').write_text(text)
    shutil.copy(HERE / 'harness/route-writer/Cargo.lock', root)
    return [closure.cargo(root, out / 'deps', env)]


def only(folder, name):
    found = sorted(Path(folder).glob(f'lib{name}-*.rlib'))
    closure.require(len(found) == 1, f'one {name} rlib in {folder}')
    return found[0]


LINK = [f'-Clinker={closure.LINKER}', '-Clink-arg=-Wl,--unresolved-symbols=ignore-all']


def externs(deps, *names):
    """The crates, and the folder of the host's procedural macros that they name."""
    return [f'-Ldependency={deps}', f'-Ldependency={deps.parents[2]}/release/deps',
            *(f'--extern={n}={only(deps, n)}' for n in names)]


def program(folder, env, source, *words):
    """One ThinLTO program whose objects stay in its folder; the linker only keeps them."""
    folder.mkdir(exist_ok=True)
    rustc(folder, env, source, '-Clto=thin', '-Csave-temps', *LINK, *words)
    return folder


BUFFER = 'drop::<std::io::BufWriter<Vec<u8>>> as fn(_)'


def snapshot(out, env):
    """build.sh of RE-009-i3910-upper-root-drops and -upper-writer: one probe, two optimisation settings."""
    deps = cargo('snapshot', out, env)
    words = ['--edition=2021', '--crate-name=snapshot_root', '-Ccodegen-units=16',
             *externs(deps, 'node115_abci_blake3', 'tikv_jemallocator')]
    source = WI / 'RE-009-i3910-a-root-release/probe.rs'
    # The second BufWriter changes the size of the records before the window; #115 has no padding there.
    two = edited(out / 'two', source, ('../../../src', str(ROOT / 'src')), keep(BUFFER))
    return [program(out / 'two', env, two, '-Copt-level=2', *words, '-o', out / 'two/root'),
            program(out / 'three', env, source, '-Copt-level=3', '-Cllvm-args=-inline-threshold=300', *words,
                    '-o', out / 'three/root')]


def listing(out, env):
    """build_sorted.py of RE-009-node115-checkpoint-listing, and check.sh of -restore-directory-copy."""
    deps, folder = cargo('anyhow', out, env), out / 'sorted'
    folder.mkdir()
    words = ['--edition=2024', '--crate-name=checkpoint_listing', '-Copt-level=3', '-Cstrip=debuginfo',
             '-Csave-temps', *externs(deps, 'anyhow', 'tikv_jemallocator'), '--out-dir', folder]
    source = WI / 'RE-009-node115-checkpoint-listing'
    rustc(folder, dict(env, RUSTC_BOOTSTRAP='checkpoint_listing'), source / 'sorted.rs', '--crate-type=lib',
          '-Clinker-plugin-lto', '-Zshare-generics=yes', *words)
    rustc(folder, env, source / 'main.rs', '--crate-type=bin', '-Clto=thin', *LINK,
          f'--extern=checkpoint_listing={folder}/libcheckpoint_listing.rlib', '-Cllvm-args=-inline-threshold=210',
          '-Cllvm-args=-import-instr-limit=50', *words)
    words = ['--edition=2024', '--crate-name=restore_words', '-Copt-level=3', '-Ccodegen-units=8',
             *externs(deps, 'anyhow', 'shlex', 'tikv_jemallocator', 'restore_words')]
    main = edited(out / 'words', WI / 'RE-009-node115-restore-directory-copy/main.rs', keep(BUFFER))
    return [folder, program(out / 'words', env, main, *words,
                            '-o', out / 'words/words')]


def edited(folder, source, *changes):
    """A copy of a probe with replacements that must each apply once."""
    text = source.read_text()
    for old, new in changes:
        closure.require(text.count(old) == 1, f'{source.name}: {old!r}')
        text = text.replace(old, new)
    folder.mkdir(exist_ok=True)
    path = folder / source.name
    path.write_text(text)
    return path


def keep(*functions):
    """Keep more functions alive in main, so that their records follow or precede the window in its object."""
    return 'fn main() {', 'fn main() {\n' + ''.join(f'    std::hint::black_box({f});\n' for f in functions)


def tail(kind, attribute='#[inline(never)]'):
    return f'\n{attribute}\npub fn tail_probe(v: {kind}) {{\n    drop(v)\n}}\n'


def native(folder):
    """src/node115-db/rocksdb-checkpoint as a module: crate paths become relative to it."""
    folder.mkdir(parents=True)
    for path in sorted((ROOT / 'src/node115-db/rocksdb-checkpoint').glob('*.rs')):
        text = path.read_text().replace('crate::owned', 'super::owned').replace('crate::retry', 'super::retry')
        (folder / path.name).write_text(text)


def rocks(out, env):
    """The storage probes over rocksdb: check.sh of four packets."""
    deps = cargo('rocks', out, env)
    words = ['--edition=2024', '-Copt-level=3']
    common = externs(deps, 'node115_db', 'rocksdb', 'tikv_jemallocator')
    folders = [out / n for n in ('a-properties', 'b-family', 'c-save', 'd-fold')]
    properties, family, save, fold = folders

    # The hash in a symbol orders the functions of an object. With this metadata 0x1691e20 and 0x169b590 are the last
    # ones of their objects, which the padding of #115 needs. The two drops only change the size of other records.
    native(properties / 'native')
    with (properties / 'native/lib.rs').open('a') as text:
        text.write(tail('Vec<Vec<Box<u64>>>'))
    rustc(properties, env, 'native/lib.rs', *words, '--crate-type=rlib', '--crate-name=node115_rocksdb_checkpoint',
          '-Cmetadata=s6', '-Ccodegen-units=16', '-Clinker-plugin-lto', *externs(deps, 'node115_db', 'rocksdb'),
          '-o', properties / 'libnode115_rocksdb_checkpoint.rlib')
    main = edited(properties, WI / 'RE-009-node115-rocksdb-checkpoint-properties/probe.rs',
                  keep('node115_rocksdb_checkpoint::tail_probe as fn(_)',
                       'drop::<std::collections::BTreeMap<u8, Box<u64>>> as fn(_)'))
    program(properties, env, main, *words, '--crate-name=checkpoint_properties', '-Ccodegen-units=16', *common,
            f'--extern=node115_rocksdb_checkpoint={properties}/libnode115_rocksdb_checkpoint.rlib',
            '-o', properties / 'program')

    source = WI / 'RE-009-node115-open-family-cleanup'
    library = edited(family, source / 'open.rs')
    with library.open('a') as text:
        text.write('\n#[inline(never)]\npub fn tail_probe(a: Vec<String>) -> usize {\n    a.len()\n}\n')
    rustc(family, env, library, *words, '--crate-type=rlib', '--crate-name=family_open', '-Ccodegen-units=4',
          '-Clinker-plugin-lto', *externs(deps, 'rocksdb'), '-o', family / 'libfamily_open.rlib')
    main = edited(family, source / 'probe.rs', keep('family_open::tail_probe as fn(_) -> _'))
    program(family, env, main, *words, '--crate-name=family_open_bin', '-Ccodegen-units=4',
            *externs(deps, 'rocksdb', 'tikv_jemallocator'), f'--extern=family_open={family}/libfamily_open.rlib',
            '-o', family / 'program')

    main = edited(save, WI / 'RE-009-node115-checkpoint-savep/save.rs',
                  keep('<rmp_serde::decode::Error as std::fmt::Display>::fmt as fn(&_, &mut _) -> _'))
    program(save, env, main, *words, '--crate-name=save_height', '-Ccodegen-units=16',
            *externs(deps, 'anyhow', 'hub_ownership', 'save_height', 'rmp', 'rmp_serde', 'serde', 'serde_json', 'itoa',
                     'tikv_jemallocator'), '-o', save / 'program')

    source = WI / 'RE-009-node115-native-hub-fold'
    main = edited(fold, source / 'local.rs', ('../../../src/node115-db/rocksdb-checkpoint', 'native'))
    edited(fold, source / 'probe.rs')
    native(fold / 'native')
    program(fold, env, main, *words, '--crate-name=local_hub_fold', '-Ccodegen-units=16', *common,
            '-o', fold / 'program')
    return folders


def write(out, env):
    """write.sh of RE-009-i3910-archive-forward with one codegen unit."""
    deps, folder = cargo('write', out, env), out / 'write'
    source = edited(folder, WI / 'RE-009-i3910-archive-forward/write.rs')
    with source.open('a') as text:
        text.write('\n#[no_mangle]\npub fn tail_probe(a: u64) -> u64 {\n    a ^ 1\n}\n')
    rustc(folder, env, '--edition=2021', '--crate-type=staticlib', '-Copt-level=3', '-Ccodegen-units=1', '-Clto=thin',
          '-Csave-temps', *externs(deps, 'rocksdb', 'tikv_jemallocator'), source, '-o', folder / 'libwrite.a')
    return [folder]


def projection(out, env):
    """build.sh of RE-009-i3910-archive-projection."""
    deps, folder = cargo('evm-block', out, env), out / 'projection'
    roots = edited(folder, WI / 'RE-011-evm-archive-row-drop-230e6e0/roots.rs', ('\nfn main()', '\nfn keep()'))
    with roots.open('a') as text:
        text.write((WI / 'RE-009-i3910-archive-projection/project.rs').read_text())
    rustc(folder, env, '--edition=2021', '--crate-type=rlib', '-Copt-level=3', '-Csymbol-mangling-version=v0',
          '-Ccodegen-units=1', '--emit=obj', '--crate-name=scan',
          *externs(deps, 'hlevm', 'rethp', 'tikv_jemallocator'), roots, '-o', folder / 'scan.o')
    return [folder]


def tree(out, env):
    """build.sh of RE-009-i3910-slot-tree. The packet used ruint 1.20.0, whose cmp tests equality before the borrow;
    the vendored 1.21.1 tests the borrow first. The copy restores the order that #115 has at 0x35bfb54..0x35bfb5f."""
    root, folder = staged(HERE / 'harness/tree', out / 'root'), out / 'tree'
    shutil.copytree(ROOT / 'src/node115-db/vendor/ruint-1.21.1', root / 'ruint')
    edited(root / 'ruint/src/algorithms', root / 'ruint/src/algorithms/mod.rs',
           ('if o {\n        Ordering::Less\n    } else if r == 0 {\n        Ordering::Equal\n',
            'if r == 0 {\n        Ordering::Equal\n    } else if o {\n        Ordering::Less\n'))
    deps = closure.cargo(root, out / 'deps', env)
    folder.mkdir()
    rustc(folder, env, '--edition=2021', '--crate-type=staticlib', '-Copt-level=3', '-Ccodegen-units=1', '-Clto=thin',
          '-Cllvm-args=-inline-threshold=130', '-Csave-temps', '--cfg', 'normal', *externs(deps, 'ruint'),
          WI / 'RE-009-i3910-slot-tree/tree.rs', '-o', folder / 'libtree.a')
    return [folder]


def point(out, env):
    """build.sh of RE-009-i3910-point-task and -point-output: the archive reader as a module of the program."""
    root, reader = staged(HERE / 'harness/point', out / 'root'), ROOT / 'src/node115-db/archive-block'
    shutil.copytree(reader, root / 'archive-block')
    text = (reader / 'Cargo.toml').read_text().split('[patch.crates-io]')[0].replace('[workspace]', '')
    (root / 'archive-block/Cargo.toml').write_text(linked(text, reader, reader, 1))
    edited(root / 'archive-block', reader / 'reader.rs',
           ('    fn point(&self', '    #[track_caller]\n    fn point(&self'),
           ('    pub fn block(&self', '    #[inline]\n    pub fn block(&self'))
    text = (WI / 'RE-009-node115-archive-joins/probe.rs').read_text().replace('../../../src', str(ROOT / 'src'))
    (root / 'probe.rs').write_text(text)
    edited(root, root / 'probe.rs',
           ('pub use node115_archive_block::{checked, reader, stored};',
            'pub use node115_archive_block::{checked, stored};\n#[path = "archive-block/reader.rs"]\nmod reader;\n'
            'use reader::BlockReader;'),
           ('checked::CheckedArchiveRow, reader::BlockReader', 'checked::CheckedArchiveRow'))
    run(['cargo', '+1.95.0', 'rustc', f'-j{closure.JOBS}', '--offline', '--locked', '--release', '--manifest-path',
         root / 'Cargo.toml', '--target', closure.TRIPLE, '--bin', 'block-join', '--', '-Csave-temps',
         '-Ccodegen-units=2', '-Copt-level=3', '-Cllvm-args=-inline-threshold=215'],
        dict(env, CARGO_TARGET_DIR=str(out / 'target')))
    return [out / 'target' / closure.TRIPLE / 'release/deps']


def join(out, env):
    """rebuild.py of RE-009-i3912-block-read-join-poll."""
    deps = cargo('join', out, env)
    return [program(out / 'join', env, WI / 'RE-009-i3912-block-read-join-poll/probe.rs', '--edition=2021',
                    '-Copt-level=3', '-Csymbol-mangling-version=v0', '-Ccodegen-units=16',
                    *externs(deps, 'tokio', 'tikv_jemallocator'), '-o', out / 'join/probe')]


def adhoc(out, env):
    """anyhow!(String) alone: Adhoc::new is then the last function of its object, as in #115."""
    deps = cargo('anyhow', out, env)
    return [program(out / 'adhoc', env, HERE / 'harness/adhoc.rs', '--edition=2021', '--crate-name=adhoc',
                    '-Copt-level=3', '-Ccodegen-units=4', *externs(deps, 'anyhow', 'tikv_jemallocator'),
                    '-o', out / 'adhoc/adhoc')]


HARNESSES = {
    'owned-dir': owned_dir, 'snapshot-fold': snapshot_fold,
    'slot-release': slot('RE-009-i3910-slot-release', 'std::vec::IntoIter<Box<u64>>', 'probe.rs', 'rowerror.rs'),
    'slot-vector': slot('RE-009-i3910-slot-vector-release', 'Vec<String>', 'probe.rs', 'row.rs',
                        cfg=['--cfg', 'single_buffer']),
    'route-writer': route_writer,
    'snapshot': snapshot, 'listing': listing, 'rocks': rocks, 'write': write, 'projection': projection,
    'tree': tree, 'join': join, 'point': point, 'adhoc': adhoc}

if __name__ == '__main__':
    sys.exit(closure.main(HERE, 'storage', WINDOWS, HARNESSES))
