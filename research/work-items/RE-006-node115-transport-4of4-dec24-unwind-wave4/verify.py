#!/usr/bin/env python3
"""Unwind records of more transport windows of node #115, from the sources of the packets that matched their code.

  verify.py [--self-test] [--rebuild] [--write]     (closure.py of RE-006-node115-transport-unwind-closure-dec24)
"""
import importlib.util
import os
from pathlib import Path
import shutil
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-006-node115-transport-unwind-closure-dec24'))
import closure  # noqa: E402

WI, ROOT = closure.WI, closure.ROOT
WAVE2 = HERE.parent / 'RE-006-node115-transport-4of4-dec24-unwind-wave2/harness'
WINDOWS = {
    0x5ab1ce0: 'profiled-mutex', 0x5ab20d0: 'profiled-mutex', 0x567bb70: 'write-sampling', 0x5626340: 'write-sampling',
    0x4e47900: 'owned-lock', 0x4775560: 'channel-error', 0x232d9e0: 'signatures', 0x2cd80f0: 'signatures',
    0x2cd8270: 'greeting-writer', 0x4784e90: 'lz4-poll', 0x4781880: 'traffic-poll', 0x2ced6b0: 'receive-select',
    0x5861cb0: 'shared-encode', 0x477f8c0: 'lz4-decoder',
    **dict.fromkeys((0x2b40880, 0x2c7ca40, 0x2cd3e80, 0x57d12a0, 0x5aa85a0), 'greeting-debug')}


def edit(path, *pairs):
    text = path.read_text()
    for old, new in pairs:
        closure.require(old in text, f'{path.name}: {old!r}')
        text = text.replace(old, new)
    path.write_text(text)


def append(path, source):
    path.write_text(path.read_text() + source.read_text())


def mutex(out, env):
    """build.sh of RE-012-node115-profiled-mutex-site-constructors, its first build."""
    packet, base, root = WI / 'RE-012-node115-profiled-mutex-site-constructors', \
        WI / 'RE-012-node115-ip-semaphore-constructor', out / 'probe'
    shutil.copytree(WAVE2 / 'ip-semaphore', root)
    for part in ('net-utils', 'observer-layout', 'src'):
        shutil.copytree(base / part, root / part)
    prefix = '../../../../../research/work-items/RE-012-node115-ip-semaphore-constructor/'
    edit(root / 'Cargo.toml', (prefix, ''), ('../../../../../', f'{ROOT}/'))
    edit(root / 'observer-layout/Cargo.toml', ('../../../../', f'{ROOT}/'))
    append(root / 'observer-layout/src/lib.rs', packet / 'site_name.rs')
    append(root / 'net-utils/src/ip_semaphore.rs', packet / 'profiled_mutex.rs')
    shutil.copy(packet / 'main.rs', root / 'src/main.rs')
    flags = '-Csave-temps --cfg node115_observer_layout --remap-path-prefix=src/../net-utils=net_utils'
    return [closure.cargo(root, out / 'target', dict(env, RUSTFLAGS=flags))]


def sampling(out, env):
    """build.sh of RE-012-node115-rw-write-sampling-builder, its first build."""
    packet, base, root = WI / 'RE-012-node115-rw-write-sampling-builder', WI / 'RE-012-node115-rw-tracking-ctor', \
        out / 'probe'
    shutil.copytree(WAVE2 / 'lock-drop', root)
    for part in ('boundary', 'model', 'src'):
        shutil.copytree(base / part, root / part)
    edit(root / 'Cargo.toml', ('@ROOT@', str(ROOT)))
    edit(root / 'model/Cargo.toml', ('../../../../src/', os.path.relpath(ROOT / 'src', root / 'model') + '/'))
    append(root / 'boundary/src/lib.rs', WI / 'RE-012-i3911-lock-drop/guard.rs')
    append(root / 'boundary/src/lib.rs', packet / 'profile.rs')
    shutil.copy(packet / 'lock.rs', root / 'src/main.rs')
    return [closure.cargo(root, out / 'target', env)]


def earlier(wave, name):
    """The build of one harness of an earlier packet."""
    def build(out, env):
        path = HERE.parent / f'RE-006-node115-transport-4of4-dec24-{wave}/verify.py'
        spec = importlib.util.spec_from_file_location(wave.replace('-', '_'), path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module.HARNESSES[name][0](out, env)
    return build


def only(folder, name):
    found = sorted(Path(folder).glob(f'lib{name}-*.rlib'))
    closure.require(len(found) == 1, f'one {name} rlib in {folder}')
    return found[0]


def rustc(folder, env, *words):
    closure.run(['rustc', '+1.95.0', '-Copt-level=3', '-Coverflow-checks=yes', *words], env, folder)


def owned_lock(out, env):
    """build.sh of RE-012-node115-whole-transport-proof."""
    packet, base = WI / 'RE-012-node115-whole-transport-proof', WI / 'RE-012-i3911-rwlock-maybe-block-in-place'
    deps = closure.cargo(WAVE2 / 'blocking', out / 'deps', env, '-p', 'tokio')
    lines = [line for line in (base / 'lib.rs').read_text().splitlines(True) if 'pack5' not in line]
    at = next(i for i, line in enumerate(lines) if 'pub fn retain() {' in line)
    lines.insert(at + 1, '    black_box(owned as fn(_, _, _, _) -> _);\n')
    folder = out / 'owned'
    folder.mkdir()
    (folder / 'lib.rs').write_text(''.join(lines) + (packet / 'owned.rs').read_text())
    flags = ['--edition=2024', '-Ccodegen-units=4', '-Csave-temps', '--out-dir', folder, f'-Ldependency={deps}']
    rustc(folder, env, '--crate-name=blocking', '--crate-type=rlib', *flags, '-Cembed-bitcode=yes',
          '-Crelocation-model=pie', f"--extern=tokio={only(deps, 'tokio')}", folder / 'lib.rs')
    rustc(folder, env, '--crate-name=driver', *flags, '-Clto=thin', f'--extern=blocking={folder}/libblocking.rlib',
          base / 'driver.rs')
    return [folder]


def channel_error(out, env):
    """check.py of RE-012-i3911-channel-error: the enum and its Display of src/net-utils in one crate."""
    text = (ROOT / 'src/net-utils/src/channel.rs').read_text()
    start = text.index('#[derive', text.index('/// Result layout shared'))
    (out / 'driver.rs').write_text(text[start:text.index('#[test]', start)] + """
fn main() {
    std::hint::black_box(<SendError as std::fmt::Display>::fmt as *const ());
}
""")
    rustc(out, env, '--edition=2021', '-Clto=thin', '-Cllvm-args=-threads=4', '-Csave-temps', 'driver.rs')
    return [out]


def signatures(out, env):
    """verify.py of RE-012-i3911-wire-signature-bincode-encoders."""
    packet = WI / 'RE-012-i3911-wire-signature-bincode-encoders'
    common = ['--edition=2021', '-Cembed-bitcode=yes', '-Adead_code', '--out-dir', out]
    rustc(out, env, *common, '-Crelocation-model=pie', '-Ccodegen-units=1', '--crate-type=rlib',
          '--crate-name=wire_sig_lib', packet / 'wire_sig_lib.rs')
    rustc(out, env, *common, '--crate-type=bin', '--crate-name=link', '-Clto=thin', '-Csave-temps',
          f'--extern=wire_sig_lib={out}/libwire_sig_lib.rlib', f'-Ldependency={out}', packet / 'link.rs')
    return [out]


def writer(out, env):
    """verify.py of RE-005-i3907-tcp-greeting-writer: writer.rs over the crates of src/net-utils."""
    deps = closure.cargo(ROOT / 'src/net-utils', out / 'deps', dict(env, CARGO_PROFILE_RELEASE_PANIC='unwind'))
    folder = out / 'writer'
    folder.mkdir()
    rustc(out, env, '--edition=2021', '-Ccodegen-units=1', f'-Ldependency={deps}', '--crate-type=rlib',
          f'-Ldependency={deps.parents[2]}/release/deps', '--crate-name=tcp_greeting', '--emit=obj,link', '--out-dir', folder,
          f"--extern=net_utils={only(deps, 'net_utils')}", f"--extern=bincode_fork={only(deps, 'bincode_fork')}",
          WI / 'RE-005-i3907-tcp-greeting-writer/writer.rs')
    return [folder]


def poll(name):
    """The workspace of RE-012-node115-tcp-reports/lz4-poll or traffic-poll without a registry."""
    def build(out, env):
        packet, root = WI / 'RE-012-node115-tcp-reports' / name, out / 'probe'
        shutil.copytree(HERE / 'harness' / name, root)
        for part in ('boundary', 'model', 'src'):
            shutil.copytree(packet / part, root / part)
        edit(root / 'Cargo.toml', ('@ROOT@', str(ROOT)))
        return [closure.cargo(root, out / 'target', env)]
    return build


def receive_select(out, env):
    """The root of data wave 3. LLVM pads the last FDE of an object to eight bytes. One more small method of the same
    type, Receiver::pending, changes the total size of the other records, and #115 has no padding for this window."""
    source, root = HERE.parent / 'RE-006-node115-transport-4of4-dec24-data-wave3/harness/receive-select', out / 'probe'
    shutil.copytree(source, root)
    edit(root / 'Cargo.toml', ('path = "../../../RE-012-node115-receive-select/src/bin/stream.rs"', 'path = "stream.rs"'),
         ('../../../../../', f'{ROOT}/'), ('../../../', f'{WI}/'))
    shutil.copy(WI / 'RE-012-node115-receive-select/src/bin/stream.rs', root)
    edit(root / 'stream.rs', ('fn main() {\n', 'fn main() {\n    black_box(Receiver::<u64>::pending as fn(&_) -> _);\n'))
    return [closure.cargo(root, out / 'target', env)]


HARNESSES = {'profiled-mutex': mutex, 'write-sampling': sampling, 'owned-lock': owned_lock,
             'channel-error': channel_error, 'signatures': signatures, 'greeting-writer': writer,
             'lz4-poll': poll('lz4-poll'), 'traffic-poll': poll('traffic-poll'),
             'receive-select': receive_select, 'shared-encode': earlier('data-wave3', 'shared-encode'),
             **{n: earlier('data-wave2', n) for n in ('lz4-decoder', 'greeting-debug')}}

if __name__ == '__main__':
    sys.exit(closure.main(HERE, 'transport', WINDOWS, HARNESSES))
