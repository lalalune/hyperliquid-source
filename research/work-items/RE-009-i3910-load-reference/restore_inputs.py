"""Compose existing Rust restore, save and publication probes in an isolated workspace."""
from pathlib import Path
from shutil import copyfile
import sys

work = Path('research/work-items')
dispatch = work/'RE-009-node115-restore-mode-dispatch'
writer = work/'RE-009-node115-checkpoint-savep'
publish = work/'RE-009-i3910-db-publish'
overlay = work/'RE-009-i3910-copy-file/overlay'
fileutils = work/'RE-009-node115-file-utils/base/src'
root = Path(sys.argv[1])
app = root/'app'
app.mkdir(parents=True, exist_ok=True)
(app/'db/src').mkdir(parents=True, exist_ok=True)
(app/'base/src').mkdir(parents=True, exist_ok=True)

def lines(buf, line, src):
    # Reproduce the coordinates observed in the #115 Location records.
    if len(buf) >= line:
        raise ValueError((line, len(buf)))
    buf.extend([''] * (line-len(buf)-1))
    buf.append(src)

def call(column, text, unwrap):
    return (' '*(column-1)+text+'.').ljust(unwrap-1)+'unwrap();'

manifest = (dispatch/'Cargo.toml').read_text()
manifest = manifest.replace('path = "hub.rs"', 'path = "db/src/db_home.rs"')
manifest = manifest.replace('../RE-009-node115-db-hub-ownership',
                            '../../../research/work-items/RE-009-node115-db-hub-ownership')
manifest = manifest.replace('restore-words = { path = "../RE-009-node115-restore-directory-copy" }',
                            'shlex = "=1.3.0"')
save_manifest = (writer/'Cargo.toml').read_text()
deps = save_manifest[save_manifest.index('rmp = '):save_manifest.index('[profile.release]')]
manifest = manifest.replace('[profile.release]', deps+'[profile.release]')
manifest = manifest.replace('[dependencies]', '''[dependencies]
markers = { path = "../../../research/work-items/RE-009-node115-checkpoint-home-selection" }''')
manifest += '\n[profile.release.package.copy-evm]\ncodegen-units = 256\n'
(app/'Cargo.toml').write_text(manifest)
copyfile(Path(__file__).with_name('Cargo.lock'), app/'Cargo.lock')

# The base helpers remain cross-crate calls. No command is executed by the runner.
for file, folder in [('limited.rs', fileutils), ('static_config.rs', fileutils),
                     ('marker.rs', publish), ('runner.rs', publish), ('parent.rs', publish),
                     ('sleep_retry.rs', overlay)]:
    copyfile(folder/file, app/file)
lib = (dispatch/'files.rs').read_text()
lib = '#![forbid(unsafe_code)]\nuse node115_db::rocks_db::RocksDbShard;\n'+lib[lib.index('pub fn shard_path'):lib.index('fn link_tree(')]
lib += '''
pub mod limited;
pub mod static_config;
pub mod runner;
pub mod marker;
pub mod sleep_retry;
#[path = "../../../src/node115-base/src/build_mode.rs"]
pub mod build_mode;
#[path = "base/src/fu.rs"]
pub mod fu;
pub use fu::{copy_dir_with_options as copy, copy_file, is_dir, is_file, touch_file as touch};
'''
(app/'files.rs').write_text(lib)
fu = (fileutils/'fu.rs').read_text().replace('use crate::sh;', '')
fu = fu.replace('use crate::build_mode::arguments;', 'use crate::build_mode::cached_arguments as arguments;')
fu = fu[:fu.index('pub fn expand_tilde')] + (publish/'parent.rs').read_text()+'\n' + fu[fu.index('pub fn tmp_path'):fu.index('fn is_rmp')]
fu += (overlay/'fu_copy.rs').read_text()+(publish/'publish.rs').read_text()
fu = fu.replace('pub fn copy_dir_with_options(', '#[track_caller]\npub fn copy_dir_with_options(')
fu = fu.replace('pub fn copy_file(', '#[track_caller]\n#[inline(never)]\npub fn copy_file(')
base = fu.splitlines()
lines(base, 254, '#[inline(always)]')
base.append('pub fn touch_file(path: &str) -> Result<()> {')
lines(base, 256, ' '*22+'touch(path)')
base.append('}')
(app/'base/src/fu.rs').write_text('\n'.join(base)+'\n')

src = (dispatch/'hub.rs').read_text()
src = src.replace('use hub_ownership::{EvmHome, Owned, is_dir, open_directory};',
                  'use hub_ownership::{Owned, open_directory};\nuse node115_db::db_home::CheckpointHome as EvmHome;\nuse markers::is_dir;')
src = src.replace('"../../../src/node115-db/', '"../../../../../src/node115-db/')
src = src.replace('use copy_evm::{copy, copy_file, is_file, touch};',
                  'use markers::is_file; use copy_evm::{copy, copy_file, touch};')
# The original dispatcher passed a formatted decimal string to a placeholder.
# Keep the typed extension dispatch in the caller crate.
save = (writer/'save.rs').read_text()
save = save[save.index('#[inline(never)]'):save.index('struct LtHashes')]
save = save.replace('save_height::write_file(', 'copy_evm::fu::write_bytes_to_file(')
src = src[:src.index('#[inline(never)]\n#[track_caller]')]+ 'use std::{ffi::OsStr, path::Path};\n'+save+src[src.index('#[inline(always)]\nfn ensure'):]
src = src.replace('fs::create_dir_all(dir)', 'fs::create_dir_all(&dir)')
body = src[:src.index('    ensure(&live).unwrap();')].splitlines()
lines(body, 286, call(5, 'ensure(&live)', 44))
body += ['    for shard in [EvmState] {', '        let src = shard_path(shard, &row.path);']
lines(body, 291, call(13, 'copy(&src, &live, true)', 88))
body += ['        if mode {', '            let dir = dest(row.height, &input.home);',
         '            let dst = shard_path(shard, &dir);', '            if !complete(shard, &dir) {']
lines(body, 302, call(21, 'copy(&src, &dst, true)', 106))
body += ['                let _ = touch(&marker(shard, &dir));', '                let _ = &*BUILD_MODE;',
         '                let source = side(&row.path);', '                if is_file(&source) {']
lines(body, 309, ' '*28+'copy_file(&source, &side(&dir))')
body += [' '*32+'.unwrap();', '                }', '            }', '        }', '    }']
lines(body, 317, '    let _ = '.ljust(26)+'savep(&row.height, &format!("{live}/{HEIGHT}"));')
suffix = src[src.index('    let _ = &*BUILD_MODE;\n    input'):]
suffix = suffix.replace('mod fixture;', '#[path = "../../fixture.rs"]\nmod fixture;')
suffix = suffix.replace('black_box(write_height as ', 'black_box(savep::<u64> as ')
suffix = suffix.replace('black_box(marker as fn(RocksDbShard, &str) -> String);',
    '''black_box(marker(black_box(EvmState), black_box("fixture")));
    black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());
    black_box(anyhow::__private::format_err as fn(std::fmt::Arguments<'_>) -> _);''')
suffix = suffix.replace('fn main() {', '''fn main() {
    black_box(serde_json::to_vec::<u64> as fn(&u64) -> _);
    black_box(savep::<LtHashes> as fn(&LtHashes,&str)->_);
    black_box(markers::prepare as fn(&markers::Home, u64)->_);
    black_box(markers::directories as fn(&markers::Home)->_);''')
save = (writer/'save.rs').read_text()
suffix += '\n' + save[save.index('struct LtHashes'):save.index('fn main()')].rstrip() + '\n'
body += suffix.splitlines()
# Use one actual base argument cache in both the caller and the helper crate.
body = ['' if line.startswith(('#[path = "../../../../../src/node115-db/src/owned_db_home/build_mode.rs"',
                                'mod build_mode;', 'static BUILD_MODE:')) else
        line.replace('let _ = &*BUILD_MODE;', 'let _ = copy_evm::build_mode::cached_arguments();')
        for line in body]
(app/'db/src/db_home.rs').write_text('\n'.join(body)+'\n')
copyfile(dispatch/'fixture.rs', app/'fixture.rs')
