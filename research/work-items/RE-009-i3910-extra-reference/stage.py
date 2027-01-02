"""Stage the released manifests and pins in scratch. Original sources stay read-only."""
from pathlib import Path
from shutil import copy2
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
UNITS = Path('research/work-items')
OUT = Path(sys.argv[1]).resolve()
OUT.mkdir()


def mirror(name, own):
    dest = OUT / name
    dest.mkdir()
    for child in sorted((ROOT / name).iterdir()):
        if child.name in own:
            continue
        (dest / child.name).symlink_to(child)


def local_manifest(path):
    (OUT / path).parent.mkdir(parents=True, exist_ok=True)
    copy2(ROOT / path, OUT / path)


mirror('src', {'node115-db'})
mirror('src/node115-db', {'rocksdb-checkpoint'})
mirror('src/node115-db/rocksdb-checkpoint', {'Cargo.toml'})
m = Path('src/node115-db/rocksdb-checkpoint/Cargo.toml')
local_manifest(m)
source = (OUT / m).read_text().replace('rocksdb = "=0.21.0"',
                                      'rocksdb = {path="../vendor/rocksdb-0.21.0", default-features=false}')
(OUT / m).write_text(source)

wi = OUT / UNITS
wi.mkdir(parents=True)
for unit in ('RE-009-node115-db-router-construction', 'RE-009-node115-owned-dir-lifetime',
             'RE-009-node115-db-table-delete', 'RE-009-i3910-a-root-scalars'):
    (wi / unit).symlink_to(ROOT / UNITS / unit)

# Reuse the bindings-only librocksdb-sys already in the repository. All other
# bindgen dependency locations come from the checkpoint crate's own patches.
patches = '\n[patch.crates-io]\nlibrocksdb-sys = { path = "../RE-009-node115-db-table-delete/rocks-sys" }\n'
deps = ('bindgen bitflags cexpr clang-sys glob lazy_static lazycell libloading memchr minimal-lexical '
        'nom peeking_take_while prettyplease regex regex-automata regex-syntax rustc-hash').split()
for line in source.split('[patch.crates-io]')[1].splitlines():
    if line.split(' = ')[0] in deps:
        patches += line.replace('../vendor', '../../../src/node115-db/vendor') + '\n'

for unit in ('RE-009-i3910-a-tracker-name', 'RE-009-node115-db-shard-guards',
             'RE-009-node115-checkpoint-home-display', 'RE-009-node115-current-evm-snapshot',
             'RE-009-node115-archive-index'):
    src = ROOT / UNITS / unit
    for file in ['Cargo.lock', 'Cargo.toml', *(f.name for f in sorted(src.glob('*.rs')))]:
        local_manifest(UNITS / unit / file)
    if not unit.endswith(('archive-index', 'current-evm-snapshot')):
        continue
    target = wi / unit / 'Cargo.toml'
    text = target.read_text().replace('rocksdb = "=0.21.0"',
        'rocksdb = {path="../../../src/node115-db/vendor/rocksdb-0.21.0", default-features=false}')
    text = text.replace('base64 = "=0.20.0"', 'base64 = {path="../../../src/node115-db/vendor/base64-0.20.0"}')
    text += patches
    if unit.endswith('current-evm-snapshot'):
        text += 'revm-bytecode = { path = "../../../src/node115-db/vendor/revm-bytecode-41.0.0" }\n'
    target.write_text(text)

copy2(HERE / 'expecting.rs', OUT)
copy2(ROOT / 'src/node115-first-party-byte-census/src/expecting_wave3.rs', OUT)
subprocess.run(['patch', '-p0', '-F0', '-i', str(HERE / 'locks.patch')], cwd=OUT, check=True)

# Retain the unjoined source as a genuine compiler control. The two functions
# under test there are the adapter wrappers in the original save probe.
from shutil import copytree
snapshot = wi / 'RE-009-node115-current-evm-snapshot'
copytree(snapshot, wi / 'original')

# The shared marker projection supplies a single DbHub and both callees.
for unit in ('RE-009-i3910-copy-file', 'RE-009-i3910-storage-dec24-shell-files',
             'RE-009-node115-checkpoint-home-selection'):
    (wi / unit).symlink_to(ROOT / UNITS / unit)
for folder in ('db', 'base', 'predicates'):
    sub = Path('RE-009-i3910-marker-reference') / folder
    copytree(ROOT / UNITS / sub, wi / sub)

manifest = snapshot / 'Cargo.toml'
text = manifest.read_text().replace('[dependencies]', '[dependencies]\nbase = { path = "../RE-009-i3910-marker-reference/base" }')
text = text.replace('anyhow = "=1.0.86"', 'anyhow = {path="../../../src/node115-base/vendor/anyhow-1.0.86"}')
manifest.write_text(text)
subprocess.run(['patch', '-p0', '-F0', '-i', str(HERE / 'joined.patch')], cwd=OUT, check=True)

# Adapt only the fixture boundary, directory selection and the hub's type.
# The property, marker and serialization routines remain the packet sources.
probe = snapshot / 'probe.rs'
text = probe.read_text().replace('use node115_rocksdb_checkpoint::{NativeHub,',
    'use db_hub::{DbHub as NativeHub, checkpoint_shard as direct};\nuse node115_rocksdb_checkpoint::{')
text = text[:text.index('#[inline(never)]\nfn direct')] + text[text.index('#[inline(always)]\nfn checksum'):]
text = text.replace('current_evm_snapshot::automatic(hub, height)', 'checkpoint_evm(hub, height).0')
probe.write_text(text)
main = snapshot / 'main.rs'
fixture = main.read_text().split('include!("probe.rs");\n')[1].replace('fn main() {', 'pub fn run() {')
fixture = fixture.replace('    let db = &hub.dbs[&EvmState];', '''    let raw = Arc::try_unwrap(hub).ok().unwrap();
    let hub = Arc::new(NativeHub { home: db_hub::Home(raw.home), dbs: raw.dbs });
    let db = &hub.dbs[&EvmState];''')
(snapshot / 'snapshot.rs').write_text('''#![forbid(unsafe_code)]
#[path = "../RE-009-i3910-marker-reference/db/src/db_hub.rs"]
mod db_hub;
#[path = "../RE-009-i3910-marker-reference/db/src/rocks_db.rs"]
mod rocks_db;
pub use db_hub::checkpoint_evm;
include!("probe.rs");
''' + fixture)
main.write_text('''fn main() {
    std::hint::black_box(current_evm_snapshot::checkpoint_evm as *const ());
    current_evm_snapshot::run();
}
''')
