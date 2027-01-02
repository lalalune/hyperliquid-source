"""Compose both scan call contexts, coordinate and retained metadata users."""
from pathlib import Path
from shutil import copyfile
import tomllib
import sys

work = Path('research/work-items')
context = work/'RE-009-i3910-home-placement-context'
stage = Path(sys.argv[1])
root = stage/'work/scan'
lock = Path(__file__).with_name('Scan.lock')
(stage/'src').mkdir(parents=True)
# Use an isolated view of the real dependencies. Only the discovery crate
# has extra Rust here, retained to test alignment specialization of RawVec.
discovery = Path('src/node115-checkpoint-discovery')
deps = {pkg['name'] for pkg in tomllib.loads(lock.read_text())['package']}
for name in sorted(deps | {'node115-base'}):
    folder = Path('src')/name
    if name.startswith('node115-') and folder.is_dir() and folder != discovery:
        (stage/folder).symlink_to(folder.absolute(), target_is_directory=True)
(stage/discovery/'src').mkdir(parents=True)
copyfile(discovery/'Cargo.toml', stage/discovery/'Cargo.toml')
for path in sorted((discovery/'src').glob('*.rs')):
    copyfile(path, stage/path)
with (stage/discovery/'src/lib.rs').open('a') as lib:
    lib.write("""
#[repr(align(32))]
pub struct Aligned(pub [u8; 32]);
#[inline(never)]
pub fn append_aligned(data: &mut Vec<Aligned>, value: Aligned) {
    data.push(value);
}
""")
markers = work/'RE-009-node115-checkpoint-home-selection'
(stage/markers).mkdir(parents=True)
for name in ['Cargo.toml', 'markers.rs']:
    copyfile(markers/name, stage/markers/name)
(root/'db/src').mkdir(parents=True, exist_ok=True)
copyfile(context/'paths.rs', root/'paths.rs')
copyfile(lock, root/'Cargo.lock')
manifest = (work/'RE-009-node115-checkpoint-scan-errors/Cargo.toml').read_text()
manifest = manifest.replace('../RE-009-node115-checkpoint-home-selection',
                            '../../research/work-items/RE-009-node115-checkpoint-home-selection')
manifest = manifest.replace('../../../src', '../../src')
manifest = manifest.replace('path = "scan.rs"', 'path = "db/src/db_home.rs"')
manifest = manifest.replace('[dependencies]', '''[dependencies]
node115-checkpoint-discovery = { path = "../../src/node115-checkpoint-discovery" }''')
manifest += '\n[profile.release.package.node115-checkpoint-discovery]\ncodegen-units = 1\n'
(root/'Cargo.toml').write_text(manifest)

src = (context/'scan.rs').read_text().replace('"../../src', '"../../../../src')
src = src.replace('node115-db/src/owned_db_home/build_mode.rs', 'node115-base/src/build_mode.rs')
src = src.replace('static BUILD_MODE: LazyLock<String> = LazyLock::new(|| build_mode::build_mode(std::env::args()));', '')
src = src.replace('let _ = &*BUILD_MODE;', 'let _ = build_mode::cached_arguments();')
src = src.replace('use std::sync::LazyLock;', '')
src = src.replace('let names = directories(&outer)?;', 'let names = sorted_names(&outer)?;')
src = src.replace('fn main() {', '''fn main() {
    use node115_checkpoint_discovery::{Aligned, append_aligned};
    black_box(append_aligned as fn(&mut Vec<Aligned>, Aligned));
    black_box(markers::prepare as fn(&markers::Home, u64) -> _);
    black_box(markers::directories as fn(&markers::Home) -> _);''')
# Move the imports below the functions. One inline wrapper supplies a common
# caller coordinate for directory enumeration in both scan contexts.
lines = src.splitlines()
lines = lines[:2] + lines[12:] + lines[2:12]
lines[11:11] = [''] * 7 + [
    '#[inline(always)]',
    'fn sorted_names(dir: &str) -> anyhow::Result<std::collections::BTreeSet<String>> {',
    ' ' * 23 + 'directories(dir)',
    '}',
]
if lines[20].index('directories(') != 23:
    raise ValueError('scan location')
(root/'db/src/db_home.rs').write_text('\n'.join(lines)+'\n')
