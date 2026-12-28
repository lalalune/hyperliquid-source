"""Retain a genuine core hub consumer in a private module or in the bin root."""
from pathlib import Path
import sys
repo, out = map(Path,sys.argv[1:3])
opt = set(sys.argv[3:])
p = out/'probe.rs'
source = p.read_text(encoding="utf-8")
roots = []
work = repo / 'research/work-items'
extra = ''
if 'hub' in opt or 'share' in opt:
    handles = (work/'RE-009-node115-core-hub/handles.rs').read_text(encoding="utf-8")
    extra += handles[handles.index('pub struct Hub'):handles.index('pub fn shared')].replace('Arc<Database>', 'Arc<OwnedDatabase>')
    extra += """
const SHARDS: [RocksDbShard; 2] = [RocksDbShard::Exchange, RocksDbShard::Rpc];

#[inline(never)]
fn build_hub(input: OwnedHome, cache: Option<usize>) -> Arc<Hub<storage_guards::CoreHome>> {
    hub_ownership::initialize_build_mode();
    let path = input.home.to_string();
    hub_ownership::ensure_dirs(&path).unwrap();
    let dbs = SHARDS.into_iter().map(|s| (s, Arc::new(input.open(s, cache)))).collect();
    Arc::new(Hub { home: input.home, dbs })
}
"""
    roots += ['build_hub']
    if 'share' in opt:
        tests = (work/'RE-009-node115-core-hub/probe.rs').read_text(encoding="utf-8")
        tests = tests[tests.index('    assert_eq!(format!("{}", hub.home)'):tests.index('    let retry = build_hub')]
        tests = tests.replace('H::SHARDS','SHARDS').replace('drop(open_directory(','drop(hub_ownership::open_directory(')
        extra += """
fn check_hub(home: storage_guards::CoreHome, cache: Option<usize>) {
    let path = home.to_string();
    let hub = build_hub(OwnedHome::new(home), cache);
""" + tests + '}\n'
        roots += ['check_hub']
if 'consumer' in opt:
    source += '\nmod users {\nuse super::*;\n' + extra.replace('\nfn ', '\npub fn ') + '}\n'
    roots = ['users::'+x for x in roots]
else:
    source += extra
source = source.replace('fn main() {', 'fn main() {\n' + ''.join(f'    black_box({x} as *const ());\n' for x in roots))
alloc = source[source.index('#[global_allocator]'):source.index("fn main() {")]
if "extalloc" in opt:
    (out/'heap.rs').write_text(alloc, encoding="utf-8")
    source = source.replace(alloc, 'extern crate heap;\n')
p.write_text(source, encoding="utf-8")
