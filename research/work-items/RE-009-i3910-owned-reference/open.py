"""Compile the guarded RocksDB open with independent typed root retention."""
from pathlib import Path
import sys
repo, out = map(Path, sys.argv[1:3])
opt = set(sys.argv[3:])
p = out / "db/src"
p.mkdir(parents=True, exist_ok=True)
source = (repo / "research/work-items/RE-009-node115-core-open/probe.rs").read_text(encoding="utf-8")
source = source.replace('dirs', 'directories')
prefix, tail = source.split("    #[inline(never)]\n    fn check(&self)")
_, tail = tail.split("\n\n    #[inline(never)]\n    pub fn open(")
main, rest = tail.split("\n\n    #[inline(always)]")
open_owned, rest = rest.split("\n\n#[inline(never)]\npub fn reopen")
open_owned = open_owned.replace("owner", "dir").replace("dir: Some(dir)", "owner: Some(dir)")
guard = (repo / "research/work-items/RE-009-node115-db-shard-guards/roots.rs").read_text(encoding="utf-8")
guard = guard[guard.index("#[inline(never)]\nfn check_db_home_evm"):guard.index("fn main()")]
evm, guard = guard.split("#[inline(never)]\nfn check_db_home_core")
evm = evm.replace("home: &OwnedHome", "home: &hub_ownership::EvmHome")
guard = "#[inline(never)]\nfn check_db_home_core" + guard
guard = guard.replace("home: &CoreHome", "home: &hub_ownership::CoreHome")
main = main.replace("self.check();", "check_db_home_core(&self.home);")
if "method" in opt:
    guard = 'impl OwnedHome {\n' + guard.replace("fn check_db_home_core(home: &hub_ownership::CoreHome)", "fn check(&self)").replace("home.to_string()", "self.home.to_string()") + '}\n'
    main = main.replace("check_db_home_core(&self.home);", "self.check();")
def locate(filename, text, anchor, line, col):
    before = text[:text.index(anchor)]
    assert before.count('\n') < line
    assert len(before.rsplit('\n', 1)[-1]) + 1 == col, (before, col)
    (p/filename).write_text('\n'*(line - before.count('\n')-1) + text, encoding="utf-8")
locate('db_home.rs', guard, 'panic!', 85, 13)
locate('owned_db_home.rs', 'impl OwnedHome {\n    #[inline(never)]\n    pub fn open(' + main + '\n}\n', '[&shard]', 72, 37)
locate('rocks_db.rs', 'impl OwnedHome {\n    #[inline(always)]' + open_owned + '\n', 'unwrap()', 58, 49)

source = prefix + "}\n" + """
include!("db/src/db_home.rs");
include!("db/src/owned_db_home.rs");
include!("db/src/rocks_db.rs");
#[inline(never)]
pub fn reopen""" + rest
roots = []
if "evm" in opt:
    source += evm
    roots.append("check_db_home_evm")
if "io" in opt:
    source += """
#[inline(never)]
fn recover(r: Result<u64, std::io::Error>) -> u64 {
    r.unwrap_or(7)
}
#[inline(never)]
fn same_cause(left: std::io::Error, right: std::io::Error) -> bool {
    let code = left.raw_os_error();
    drop(left);
    let other = right.raw_os_error();
    drop(right);
    code == other
}
"""
    roots += ["recover", "same_cause"]
if "it" in opt:
    for typ in ("rocksdb::ColumnFamily", "*mut librocksdb_sys::rocksdb_column_family_handle_t"):
        item = "std::collections::btree_map::IntoIter<String," + typ + ">"
        roots += [f"<{item} as Iterator>::next", f"std::ptr::drop_in_place::<{item}>"]
source = source.replace("fn main() {", "fn main() {\n" + ''.join(f"    black_box({name} as *const ());\n" for name in roots))
if "lean" in opt:
    left, after = source.split('pub fn exercise')
    source = left + 'use std::hint::black_box;' + after.split('use std::hint::black_box;')[1]
    source = source.replace('    black_box(exercise as fn(&std::path::Path, RocksDbShard, Option<usize>));\n', '')
    source = source[:source.index("    let arg =")] + '}\n' + source[source.index("    let arg ="):].split('\n}\n',1)[1]
if "glue" in opt:
    source = source.replace('fn main() {', 'fn main() {\n    black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());')
if "dedicated" in opt:
    before, after = source.split('pub fn exercise')
    exercise, after = after.split('use std::hint::black_box;')
    source = before + 'mod validation {\nuse super::*;\npub fn exercise' + exercise + '}\nuse validation::exercise;\nuse std::hint::black_box;' + after
if "home" in opt:
    source = source.replace("hub_ownership::CoreHome", "storage_guards::CoreHome")
    file = p / "db_home.rs"
    file.write_text(file.read_text(encoding="utf-8").replace("hub_ownership::CoreHome","storage_guards::CoreHome"), encoding="utf-8")
(out/"probe.rs").write_text(source, encoding="utf-8")
