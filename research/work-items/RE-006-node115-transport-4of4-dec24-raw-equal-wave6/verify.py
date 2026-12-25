#!/usr/bin/env python3
"""Blind placement of eleven metered channel constructors of node #115: verify.py [--self-test] [--rebuild] [--write]

Placement rules are in marks.py; build, records and command line are those of raw_equal.py of the first wave.
"""
from pathlib import Path
import shutil
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import marks  # noqa: E402

raw_equal, closure = marks.raw_equal, marks.raw_equal.closure
WI, ROOT, require = closure.WI, closure.ROOT, closure.require
OOM = 'std::alloc::handle_alloc_error(Layout::new::<Block<T>>())'


def channels(server):
    """build.sh of RE-001-node115-residual-stream-channels, its first mode, from the vendored Tokio of this repository."""
    def build(out, env):
        deps = closure.cargo(HERE / 'harness/links', out / 'deps', env)
        pin, = deps.glob('libpin_project_lite-*.rlib')
        heap, = deps.glob('libtikv_jemallocator-*.rlib')
        tokio, made = out / 'tokio-1.53.1', out / 'made'
        shutil.copytree(ROOT / 'src/net-utils/vendor/tokio-1.53.1', tokio)
        made.mkdir()
        block = tokio / 'src/sync/mpsc/block.rs'
        text = block.read_text()
        require(text.count(OOM) == 1, 'one allocation failure in block.rs')
        block.write_text(text.replace(OOM, '{ let oom: fn(Layout) -> ! = std::alloc::handle_alloc_error; '
                                           'oom(Layout::new::<Block<T>>()) }'))
        flags = ['rustc', '+1.95.0', '--edition=2021', '-O', '-Coverflow-checks=yes', '--cap-lints=allow',
                 f'-Ldependency={deps}', f'--out-dir={made}']
        closure.run([*flags, '--crate-name=tokio', '--crate-type=rlib', '--cfg', 'feature="sync"',
                     '-Cembed-bitcode=yes', '-Ccodegen-units=3', f'--extern=pin_project_lite={pin}',
                     tokio / 'src/lib.rs'], env)
        flags += ['-Clto=thin', f'--extern=tokio={made}/libtokio.rlib']
        last = [f'--extern=tikv_jemallocator={heap}', '-Csave-temps', '-Crelocation-model=pie', '-Clinker=true',
                '-Ccodegen-units=1', '--crate-name=channels', WI / 'RE-001-node115-residual-stream-channels/channels.rs']
        if server:
            source = WI / 'RE-008-node115-consensus-identity-batch-17/source/messages.rs'
            closure.run([*flags, '--crate-type=rlib', '--crate-name=messages', '-Ccodegen-units=2', source], env)
            closure.run([*flags, f'--extern=messages={made}/libmessages.rlib', '--cfg', 'server',
                         '-Cllvm-args=-import-instr-limit=500', *last], env)
        else:
            closure.run([*flags, '-Cllvm-args=-inline-threshold=800', *last], env)
        return [made]
    return build


HARNESSES = {'pair': (channels(False), 'channels'), 'fixed': (channels(True), 'channels')}
WINDOWS = {
    **dict.fromkeys((0x2cee240, 0x2cee450, 0x2cee660, 0x2cee870, 0x2ceea80, 0x2ceec90, 0x2ceeea0), ('fixed', None, None)),
    **dict.fromkeys((0x2cef0b0, 0x2cef2c0, 0x2cef4d0, 0x2cef6e0), ('pair', None, None))}

if __name__ == '__main__':
    sys.exit(raw_equal.main(HERE, 'verify', 'transport', WINDOWS, HARNESSES))
