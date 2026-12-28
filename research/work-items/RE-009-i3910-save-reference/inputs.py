"""Generate the three isolated Rust link inputs. Run from the checkout root."""
from pathlib import Path
from shutil import copyfile
import sys

work = Path('research/work-items')
app = Path(sys.argv[1])/'app'
reader = (work/'RE-009-i3910-restore-placement/load.rs').read_text(encoding="utf-8")
context = work/'RE-009-i3910-home-placement-context'
pruning = work/'RE-009-i3910-checkpoint-prune'

# Use the same locked restore fixture as the linked checkpoint probe. Its
# publication helpers already compile in a separate Rust library.
manifest = (app/'Cargo.toml').read_text(encoding="utf-8")
manifest = manifest.replace('[dependencies]\n', '[dependencies]\nchrono = "=0.4.38"\n')
for name in ('preflight',):
    manifest += f'\n[[bin]]\nname = "{name}"\npath = "{name}.rs"\n'
(app/'Cargo.toml').write_text(manifest, encoding="utf-8")
copyfile(Path(__file__).with_name('Cargo.lock'), app/'Cargo.lock')
with (app/'files.rs').open('a') as lib:
    lib.write('\npub mod order;\npub mod paths;\n')
copyfile(pruning/'order.rs', app/'order.rs')
paths = (context/'paths.rs').read_text(encoding="utf-8")
(app/'paths.rs').write_text(paths.replace('"../../src', '"../../../src'), encoding="utf-8")

# Keep the reader and writer diagnostics distinct. The captured String
# in the former and &str in the latter select different Display instances.
source = app/'db/src/db_home.rs'
s = source.read_text(encoding="utf-8").replace('hub_ownership::ensure_dirs(path)', 'copy_evm::fu::ensure_dirs(path)')
s = s.replace('serde_json::to_vec_pretty(value).map_err(|e| anyhow::anyhow!("savep {path}: {e}"))',
              'serde_json::to_vec_pretty(value).map_err(|e| report(format_args!("savep {path}: {e}")))')
s += '\n' + reader[reader.index('#[inline(never)]\nfn report'):]
s += '\n' + reader[reader.index('#[inline(never)]\nfn json'):reader.index('fn main()')]
s = s.replace('fn main() {', '''fn main() {
    black_box(rmp_serde::to_vec_named::<i64> as fn(&i64)->_);
    black_box(json as fn(_, _) -> _);
    black_box(read as fn(_, _) -> _);
    black_box(std::ptr::drop_in_place::<serde_json::Error> as *const ());''')
source.write_text(s, encoding="utf-8")

# Specialize the established retry body for fs::remove_dir_all. Retain
# an address-taking use so the optional delays and operation remain inputs.
retry = (work/'RE-009-node115-checkpoint-retries/main.rs').read_text(encoding="utf-8")
retry = retry[retry.index('#[inline(never)]\nfn sleep_retry'):retry.index('#[inline(always)]\nfn ensure')]
retry = retry.replace('fn sleep_retry<T, F: FnMut() -> Result<T>>(\n    mut op: F,', 'fn retry(\n    path: &&str,')
retry = retry.replace(') -> Result<T> {', ''') -> anyhow::Result<()> {
    let op = || -> anyhow::Result<()> { Ok(fs::remove_dir_all(*path)?) };''')
(app/'retry.rs').write_text('''
use copy_evm::sleep_retry::{duration_from_seconds, Duration};
use std::thread;
''' + retry, encoding="utf-8")
retain = '''    black_box(markers::prepare as fn(&markers::Home, u64) -> _);
    black_box(markers::directories as fn(&markers::Home) -> _);'''

pre = (work/'RE-009-node115-evm-restore-preflight/hub.rs').read_text(encoding="utf-8")
pre = pre.replace('use hub_ownership::{EvmHome, Owned, is_dir, open_directory};',
                  'use hub_ownership::{EvmHome, Owned, open_directory};\nuse markers::is_dir;')
pre = pre[:pre.index('#[path = "../../../src/node115-db/')] + 'include!("retry.rs");\n' + pre[pre.index('#[inline(never)]\nfn preflight'):]
pre = pre.replace('let _ = &*BUILD_MODE;', 'let _ = copy_evm::build_mode::cached_arguments();')
pre = pre.replace('remove(&stale.as_str()', 'retry(&stale.as_str()')
pre = pre.replace('remove as fn(&&str, &str, Option<&[f64]>)', 'retry as fn(&&str, &str, Option<&[Duration]>)')
pre = pre.replace(', sync::LazyLock', '')
# Vary alignment and capacity floors to keep both formatting methods and
# their shared reserve helper generic. These do not change preflight.
pre = pre.replace('fn main() {', '''#[repr(align(32))]
struct Wide([u8; 32]);
fn main() {
    black_box(Vec::<()>::reserve as fn(&mut Vec<()>, usize));
    black_box(Vec::<[u8; 2048]>::reserve as fn(&mut Vec<[u8; 2048]>, usize));
    black_box(Vec::<Wide>::reserve as fn(&mut Vec<Wide>, usize));
''' + retain + '''
    black_box(std::ptr::drop_in_place::<Owned<EvmHome>> as *const ());''')
(app/'preflight.rs').write_text(pre, encoding="utf-8")

# Keep the proven scanner's diagnostic coordinates and aligned growth
# context in the actual program linked with prune.
stage = Path(sys.argv[1])/'stage/work/scan'
db = stage/'db/src'
copyfile(Path(__file__).with_name('Scan.lock'), stage/'Cargo.lock')
for file in ['order.rs', 'sleep_retry.rs']:
    copyfile(app/file, stage/file)
with (stage/'paths.rs').open('a') as lib:
    lib.write('\npub mod order;\npub mod sleep_retry;\n')
manifest = (stage/'Cargo.toml').read_text(encoding="utf-8").replace('[dependencies]', '[dependencies]\nchrono = "=0.4.38"')
(stage/'Cargo.toml').write_text(manifest, encoding="utf-8")
(db/'retry.rs').write_text((app/'retry.rs').read_text(encoding="utf-8").replace('copy_evm', 'checkpoint_scan'), encoding="utf-8")
scan = (db/'db_home.rs').read_text(encoding="utf-8")
scan = scan.replace('fn main() {', '''fn main() {
    black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());
    black_box(checkpoint_scan::order::sort as fn(&mut [(String,u64)]));
    black_box(prune as fn(&Home,usize)->_);
    black_box(retry as fn(&&str,&str,Option<&[Duration]>)->_);''')
program = (work/'RE-009-node115-abci-program-label/probe.rs').read_text(encoding="utf-8")
(db/'name.rs').write_text(program[program.index('mod convert {'):program.index('#[unsafe(no_mangle)]')], encoding="utf-8")
prune = (pruning/'prune.rs').read_text(encoding="utf-8")
prune = '''
include!("retry.rs");
use anyhow::Result;
use checkpoint_scan::order;
static CONFIG: LazyLock<String> = LazyLock::new(name);
include!("name.rs");
#[inline(always)]
fn timestamp() -> impl std::fmt::Display {
    chrono::Utc::now().naive_utc().format("%Y-%m-%dT%H:%M:%S%.3fZ")
}
#[inline(never)]
''' + prune[prune.index('pub fn prune('):]
prune = prune.replace('home: &String', 'home: &Home').replace('if unsafe { is_dir(&p) }', 'if is_dir(&p)')
prune = prune.replace('    #[cfg(not(local_sort))]\n', '')
prune = prune.replace('    #[cfg(local_sort)]\n    rows.sort_by_key(|x| std::cmp::Reverse(x.1));\n', '')
(db/'db_home.rs').write_text(scan+'\nuse std::sync::LazyLock;\n'+prune, encoding="utf-8")
