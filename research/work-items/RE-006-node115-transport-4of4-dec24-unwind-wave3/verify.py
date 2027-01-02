#!/usr/bin/env python3
"""Unwind records of seven more transport windows of node #115.

  verify.py [--self-test] [--rebuild] [--write]     (closure.py of RE-006-node115-transport-unwind-closure-dec24)
"""
from pathlib import Path
import re
import shutil
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-006-node115-transport-unwind-closure-dec24'))
import closure  # noqa: E402

WI, ROOT, run = closure.WI, closure.ROOT, closure.run
WINDOWS = {
    0x16eee50: 'ip-semaphore', 0x4770f40: 'ip-semaphore', 0x232b9b0: 'greeting-two-pass', 0x2b782e0: 'stream-connect',
    0x477ad40: 'alert-decoder', 0x4781450: 'tcp-reports', 0x5ab6df0: 'blocking-recv'}

# LLVM pads the last FDE of an object to eight bytes. One more function changes the total size of the other records, and
# not the code of the window.
PROBE = '\n#[inline(never)]\npub fn tail_probe(a: u64) -> u64 {\n    a ^ 1\n}\n'


def absolute(text):
    """Relative paths of a source or manifest that is copied to the scratch folder."""
    text = text.replace('../../../../../', f'{ROOT}/').replace('../../../src/', f'{ROOT}/src/')
    return text.replace('../../../', f'{WI}/').replace('@ROOT@', str(ROOT))


def replace(text, old, new):
    closure.require(text.count(old) == 1, f'one {old!r}')
    return text.replace(old, new)


def keep(path=''):
    return f'fn main() {{\n    black_box({path}tail_probe as fn(u64) -> u64);'


def start(harness, out, main):
    """A scratch copy of a Cargo root with a main.rs."""
    root = out / 'probe'
    shutil.copytree(harness, root)
    text = absolute((root / 'Cargo.toml').read_text())
    (root / 'Cargo.toml').write_text(re.sub(r'(\[\[bin\]\]\nname = "[^"]+"\npath = ")[^"]+', r'\1main.rs', text))
    (root / 'main.rs').write_text(absolute(main))
    return root


def simple(harness, source):
    """The program of a packet with the probe next to its main."""
    def build(out, env):
        root = start(harness, out, replace(source.read_text(), 'fn main() {', PROBE + keep()))
        return [closure.cargo(root, out / 'target', env)]
    return build


def greeting(out, env):
    """A second instance of the window's generic function shares its codegen unit."""
    text = (WI / 'RE-012-node115-greeting-two-pass/harness/src/main.rs').read_text()
    more = ('#[inline(never)]\nfn encode_probe(a: &u64) -> Result<Vec<u8>, EncodeError> {\n    encode_to_vec_sized_value('
            'a, standard())\n}\n\nfn main() {\n    black_box(encode_probe as *const ());')
    root = start(HERE / 'harness/greeting-two-pass', out, replace(text, 'fn main() {', more))
    return [closure.cargo(root, out / 'target', env)]


def decoder(out, env):
    """The probe is a method of the reader type, like the other users in model.rs, so it shares the decoder's unit."""
    packet = WI / 'RE-012-i3911-alert-decoder'
    root = start(HERE.parent / 'RE-006-node115-transport-4of4-dec24-data-wave2/harness/alert-decoder', out,
                 (packet / 'driver.rs').read_text())
    text = replace((packet / 'model.rs').read_text(), '        fn pair<T>(&mut self, errs: [Error; 2]);\n',
                   '        fn pair<T>(&mut self, errs: [Error; 2]);\n        fn tail<T>(a: u64) -> u64;\n')
    text = replace(text, '    impl Release for Reader {\n', '    impl Release for Reader {\n        #[inline(never)]\n'
                   '        fn tail<T>(a: u64) -> u64 {\n            a ^ 1\n        }\n')
    text = replace(text, '            Reader::pair::<u8> as *const (),\n',
                   '            Reader::pair::<u8> as *const (),\n            Reader::tail::<u8> as *const (),\n')
    (root / 'model/model.rs').write_text(text)
    manifest = (root / 'model/Cargo.toml').read_text()
    (root / 'model/Cargo.toml').write_text(re.sub(r'(\[lib\]\npath = ")[^"]+', r'\1model.rs', manifest))
    return [closure.cargo(root, out / 'target', env)]


def reports(out, env):
    """The probe is in the module of the window, so src/net-utils is copied without its vendored crates."""
    main = (WI / 'RE-012-node115-tcp-reports/src/main.rs').read_text()
    root = start(HERE.parent / 'RE-006-node115-transport-4of4-dec24-data-wave1/harness/tcp-reports', out,
                 replace(main, 'fn main() {', keep('net_utils::tcp::asynchronous::')))
    source, copy = ROOT / 'src/net-utils', root / 'net-utils'
    shutil.copytree(source / 'src', copy / 'src')
    manifest = (source / 'Cargo.toml').read_text().split('[patch.crates-io]')[0]
    manifest = re.sub(r'path = "(\.\.[^"]*)"', lambda m: f'path = "{(source / m[1]).resolve()}"', manifest)
    (copy / 'Cargo.toml').write_text(re.sub(r'^\[workspace\]\n(exclude = .*\n)?', '', manifest, flags=re.M))
    module = copy / 'src/tcp/asynchronous.rs'
    module.write_text(module.read_text() + PROBE)
    text = (root / 'Cargo.toml').read_text()
    text = replace(text, f'path = "{source}"', 'path = "net-utils"')
    (root / 'Cargo.toml').write_text(replace(text, '[workspace]\n', '[workspace]\nexclude = ["net-utils"]\n'))
    return [closure.cargo(root, out / 'target', env)]


def receiver(out, env):
    packet = WI / 'RE-012-i3911-b-blocking-recv'
    text = replace((packet / 'src/main.rs').read_text(), '"../net_utils/lib.rs"', f'"{packet}/net_utils/lib.rs"')
    root = start(HERE / 'harness/blocking-recv', out, '')
    (root / 'src').mkdir()
    (root / 'src/main.rs').write_text(replace(text, 'fn main() {', PROBE + keep()))
    return [closure.cargo(root, out / 'target', env)]


def semaphore(out, env):
    """build.sh of RE-012-node115-ip-semaphore-constructor: the length of the remapped path is in the code of 0x4770f40.
    Functions of an object are ordered by symbol. With the two new names the closure 0x16eee50 is the last one."""
    rename = (r'name = "ip-semaphore-constructor"', 'name = "ip-sem"'), (r'\bPerIp\b', 'PerIpPool')
    packet = WI / 'RE-012-node115-ip-semaphore-constructor'
    root = start(HERE.parent / 'RE-006-node115-transport-4of4-dec24-unwind-wave2/harness/ip-semaphore', out, '')
    for part in ('src', 'net-utils'):
        shutil.copytree(packet / part, root / part)
    text = (root / 'Cargo.toml').read_text()
    (root / 'Cargo.toml').write_text(replace(text, 'path = "main.rs"', 'path = "src/main.rs"'))
    for path in (root / 'Cargo.toml', root / 'Cargo.lock', *sorted(root.rglob('*.rs'))):
        text = path.read_text()
        for old, new in rename:
            text = re.sub(old, new, text)
        path.write_text(text)
    flags = '-Csave-temps --cfg node115_observer_layout --remap-path-prefix=src/../net-utils=net_utils'
    return [closure.cargo(root, out / 'target', dict(env, RUSTFLAGS=flags))]


HARNESSES = {
    'ip-semaphore': semaphore,
    'greeting-two-pass': greeting, 'alert-decoder': decoder, 'tcp-reports': reports, 'blocking-recv': receiver,
    'stream-connect': simple(HERE.parent / 'RE-006-node115-transport-4of4-dec24-data-wave1/harness/stream-connect',
                             WI / 'RE-012-i3911-stream-connect-and-drops/src/main.rs')}

if __name__ == '__main__':
    sys.exit(closure.main(HERE, 'transport', WINDOWS, HARNESSES))
