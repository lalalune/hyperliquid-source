"""Combine the foundation registration and the two production directory paths."""
from pathlib import Path
import sys

repo, out = [Path(x).resolve() for x in sys.argv[1:3]]
owner = repo/"src/node115-db/src/owned_db_home"
base = repo/"src/node115-base/src"
items = repo/"research/work-items"
(out/"base/src").mkdir(parents=True, exist_ok=True)
(out/"db/src").mkdir(parents=True, exist_ok=True)
reg = (items/"RE-001-node115-foundation-registration/main.rs").read_text()
reg = reg[:reg.index("fn main()")]
reg = reg.replace('include!("../../../src/node115-base/src/registration/token.rs");', 'include!("singleton_set.rs");')
reg = reg[:reg.index("#[global_allocator]")] + reg[reg.index("static NAMES"):]
reg += """
use std::sync::LazyLock;
pub mod build_mode;
static BUILD_MODE: LazyLock<String> = LazyLock::new(|| build_mode::build_mode(std::env::args()));
pub fn initialize_build_mode() {
    let _ = &*BUILD_MODE;
}

#[inline(never)]
pub fn keep_registration() {
    fn require_name(lock: &Mutex<BTreeSet<String>>, name: &str) {
        assert!(lock.lock().contains(name));
    }
    black_box(require_name as *const ());
    black_box(Registration::strict as *const ());
    black_box(Registration::with_fallback::<fn() -> u64> as *const ());
    black_box(std::ptr::drop_in_place::<Registration> as *const ());
    black_box(BTreeSet::<String>::insert as *const ());
    black_box(BTreeSet::<String>::remove::<String> as *const ());
}
"""
(out/"base/src/lib.rs").write_text(reg)
(out/"base/src/build_mode.rs").write_text((owner/"build_mode.rs").read_text())
source = (base/"registration/token.rs").read_text()
if "internal" in sys.argv[3:]:
    source = source.replace("pub fn with_fallback<","pub(crate) fn with_fallback<")
(out/"base/src/singleton_set.rs").write_text(source[:source.index("#[cfg(test)]")])
text = (owner/"directory.rs").read_text()
text = text[:text.index("// RE-005")]
text = text.replace('use super::singleton::Singleton;', 'use base::Registration;')
text = text.replace('Singleton::new', 'Registration::strict').replace('_registration: Singleton', '_registration: Registration')
text = text.replace('{Arc, LazyLock}', 'Arc').replace('let _ = &*BUILD_MODE;', 'base::initialize_build_mode();')
lines = [x for x in text.splitlines() if not x.strip().startswith("//")]
at, = [i for i, x in enumerate(lines) if "assert!(" in x]
assert at <= 20 and lines[at].index("assert!") == 8
(out/"db/src/owned_db_home.rs").write_text("\n"*(20-at)+"\n".join(lines)+"\n")
(out/"db/src/lib.rs").write_text("""#![forbid(unsafe_code)]
mod owned_db_home;
pub use owned_db_home::OwnedDbDir;
#[inline(never)]
pub fn release(owner: std::sync::Arc<OwnedDbDir>) { drop(owner) }
""")
(out/"link.rs").write_text("""#![forbid(unsafe_code)]
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    base::keep_registration();
    black_box(db::OwnedDbDir::new as *const ());
    black_box(db::release as *const ());
}
""")
