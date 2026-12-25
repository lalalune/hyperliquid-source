"""Combine the existing MIT range, handle and join-error probes in a scratch tree."""
from pathlib import Path
import sys

here = Path(__file__).resolve().parent
other = here.parent
harness = other/'RE-011-i3922-store-range/harness'
out = Path(sys.argv[1])
variant = sys.argv[2]

def write(rel, text):
    path = out / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)

def source(rel):
    return (harness / rel).read_text()

reader = source('db/src/block_reader.rs').replace('Arc<u64>', 'Arc<owned::Database>')
write('db/src/block_reader.rs', reader)
lu = source('base/src/lu.rs')
error = (other/'RE-009-node115-archive-join-error/probe.rs').read_text()
helpers = error[error.index('#[inline(never)]'):error.index('use std::sync')]
helpers = helpers.replace('fn diagnostic(', 'pub fn diagnostic(')
lu = lu[:lu.index('#[inline(never)]')] + helpers + lu[lu.index('pub async fn background'):]
lu = lu.replace('\n' * 20, '\n' * (20 + 110 - lu[:lu.index(') -> Result<T>')].count('\n')), 1)
write('base/src/lu.rs', lu)
store = source('evm_rpc/src/evm_store.rs').replace('#![forbid(unsafe_code)]','')
store = store.replace('#[global_allocator]\nstatic GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;', '#[cfg(not(test))]\nmod allocator;')
if variant != 'single':
    store = store.replace('fn main() {', 'fn main() { std::hint::black_box(lu::diagnostic(format_args!("archive")));')
if variant != 'last':
    store = store.replace('second', 'suspended')
store = store.replace('Arc::new(0)', 'owned::database()')
write('evm_rpc/src/evm_store.rs', store)
write('evm_rpc/src/allocator.rs', (other/'RE-009-node115-abci-line-count-watch/probe/alloc.rs').read_text())

# The unlinked compiler comparison uses the uninstrumented harness above.
test = store.replace('std::hint::black_box(&mut self.0);','observed::release(self.0[0]);')
test = test.replace('../../db/src/block_reader.rs', '../../db/src/test_reader.rs')
write('evm_rpc/src/test.rs', test + (here/'tests.rs').read_text())
query = '''let n = self.flag as usize;
            let mut rows = Vec::with_capacity(n+2);
            rows.extend((0..n).map(|i| Row([i as u64;124])));
            assert_eq!(rows.capacity(), n+2);
            rows'''
write('db/src/test_reader.rs', reader.replace('(0..self.flag).map(|_| Row([0; 124])).collect()',query))
