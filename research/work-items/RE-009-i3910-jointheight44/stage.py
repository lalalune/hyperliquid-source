"""Use the two existing Cargo targets as the two selector consumers."""
from pathlib import Path
import sys

root = Path(sys.argv[1])
db = root/'db/src/db_home.rs'
paths = root/'paths.rs'


def replace(text, before, after):
    if text.count(before) != 1:
        raise ValueError(f'source changed {before!r}')
    return text.replace(before, after)


# The bin and lib use the *same file*. Preserve the caller coordinate at
# db/src/db_home.rs:21:24 and share the real argument cache via the library.
src = replace(db.read_text(), '''#[path = "../../../../src/node115-base/src/build_mode.rs"]
mod build_mode;''', 'use checkpoint_scan::build_mode;\n')
src = replace(src, '#[global_allocator]', '#[cfg(driver)] #[global_allocator]')
src = replace(src, 'fn exact<const INLINE', 'pub(crate) fn exact<const INLINE')
src = replace(src, 'fn main() {', '''pub fn main() {
    #[cfg(driver)]
    black_box(build_mode::argument_summary as fn(std::env::Args) -> String);
    #[cfg(driver)]
    if std::env::args().nth(2).as_deref() == Some("library") {
        return checkpoint_scan::fixture();
    }''')
src = replace(src, 'assert_eq!(inline(&home, height), exact(&home, height));',
              '''assert_eq!(inline(&home, height), exact(&home, height));
        #[cfg(driver)]
        assert_eq!(checkpoint_scan::checkpoint(&home, height), crate::exact::<true>(&home, height));''')
db.write_text(src)

lib = replace(paths.read_text(), 'pub mod order;', '''extern crate self as checkpoint_scan;

#[path = "db/src/db_home.rs"]
mod by_height;

pub fn checkpoint(home: &node115_db::db_home::CheckpointHome, height: u64) -> Option<(String, u64)> {
    by_height::exact::<true>(home, height)
}

pub mod order;''')
paths.write_text(lib + '''pub use by_height::main as fixture;
#[path = "../../src/node115-base/src/build_mode.rs"]
pub mod build_mode;
''')
# Preserve a reproducible, untuned control as well as the joint build.
if len(sys.argv) > 2 and sys.argv[2] == 'plain':
    raise SystemExit

# Use the checked-in argument implementation. Reorder its existing items
# as in arguments-link/layout.patch, so panic sites stay at 28:13 and 30:26.
base = Path('src/node115-base/src')
source = (base/'build_mode.rs').read_text()
runtime = (base/'runtime_utils.rs').read_text()
i = runtime.index('pub fn has_stderr_redirect(')
predicate = runtime[i:runtime.index('\n}', i)+2]
start = source.index('static ARGUMENTS:')
mode = source.splitlines()[0]+'\n\nuse std::sync::LazyLock;\n\n'
mode += replace(source[start:].replace('std::sync::LazyLock', 'LazyLock'), 'fn summarize<I:',
                '// Preserve the iterator constructor in the same routine as the loop.\nfn summarize<I:')
mode += '\n' + source[source.index('#[derive'):source.index('// #115 0x64f01c0')]
mode += '\n#[inline(never)]\n' + predicate + '\n'
dest = root/'base/src/build_mode.rs'
dest.parent.mkdir(parents=True, exist_ok=True)
dest.write_text(mode)
paths.write_text(replace(paths.read_text(), '../../src/node115-base/src/build_mode.rs', 'base/src/build_mode.rs'))
db.write_text(replace(db.read_text(), 'pub fn main() {', '''pub fn main() {
    #[cfg(driver)]
    black_box(build_mode::has_stderr_redirect as fn(&str) -> bool);'''))
