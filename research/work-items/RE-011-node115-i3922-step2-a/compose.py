"""Assemble the two offline Rust probes, preserving observed panic coordinates."""
from pathlib import Path
import sys

packet = Path(__file__).resolve().parent
base = packet.parent
root = base.parents[1]
out = Path(sys.argv[1])
selector = (base / 'RE-011-i3922-store-block-at/harness/evm_rpc/src/evm_store.rs').read_text()
ranges = base / 'RE-011-i3922-store-range/harness'
archive = (root / 'src/node115-db/archive-block/async_reader.rs').read_text()
alloc = (base / 'RE-011-node115-i3922-pair-a/response.rs').read_text().split('// Pass-through')[0]
alloc = alloc.replace('use std::ptr::{copy_nonoverlapping, NonNull};', '')


def write(path, text):
    file = out / path
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(text)


def between(text, first, last):
    return text[text.index(first):text.index(last, text.index(first))]


# Isolate the established selector lowering as a second, independent build.
# Replace its allocator while retaining line 488.
alone = selector.replace('#![forbid(unsafe_code)]', '')
alone = alone.replace(between(alone, 'use tikv_jemallocator', '#[derive(Clone, Copy)]'),
                      'mod allocator;\n\n\n')
write('solo/evm_rpc/src/evm_store.rs', alone)
write('solo/evm_rpc/src/allocator.rs', alloc)

write('base/src/lu.rs', (ranges / 'base/src/lu.rs').read_text())
reader = (ranges / 'db/src/block_reader.rs').read_text().split('impl Reader')[0]
reader = reader.replace('Arc<u64>', 'Arc<owned::Database>') + '''
pub struct InvalidBlockHeight(pub u64);
impl Reader {
    fn block(&self, height: u64) -> Result<Block, InvalidBlockHeight> { lookup(self, height) }
}
'''
point = between(archive, 'pub async fn block(', '/// Return just')
point = point.replace('reader: BlockReader', 'reader: Reader').replace('impl Copy + Send', 'Extra17')
point = point.replace('CheckedArchiveRow', 'Block').replace('background(', 'lu::background(')
head, body = (reader + point).split('pub async fn block(', 1)
args, code = body.split('{', 1)
head += 'pub async fn block(' + args.rstrip()
reader = '\n' * (26 - head.count('\n')) + head + ' ' * (69 - len(head.splitlines()[-1])) + '{' + code
write('db/src/block_reader.rs', reader)
write('evm_rpc/src/allocator.rs', alloc)
combined = '''#![allow(dead_code)]
#[path="../../base/src/lu.rs"] mod lu;
#[path="../../db/src/block_reader.rs"] mod reader;
use reader::*;
#[cfg(not(test))] mod allocator;
'''
combined += (packet / 'probe.rs').read_text()
combined += between(selector, '#[derive(Clone, Copy)]', '#[derive(Clone, Copy, Default)]')
combined += between(selector, 'pub enum Block {', '#[inline(never)]')
combined += between(selector, 'macro_rules!', 'pub struct Leaf')
combined += between(selector, 'pub async fn caller_a', 'pub async fn other_fetch')
combined += between(selector, 'fn drive<', 'fn main()')
combined += between(selector, 'impl From<E32>', '#[cfg(test)]')
combined = combined.replace('Extra17::default()', 'Extra17::from([0u8;4])')
combined = combined.replace('Extra17(true, [3; 16])', 'Extra17::from([3u8;16])')
combined += '\n' * (482 - combined.count('\n'))
combined += between(selector, 'pub async fn get_block_at(', '    let result = fetch_block(')
combined += '''    let result = block(Reader {
        bytes: store.reader.bytes.clone(),
        db: store.reader.db.clone(),
        flag: store.reader.flag,
    }, n, extra).await;
'''
combined += selector[selector.index('    // Stage the fetched'):]
write('evm_rpc/src/evm_store.rs', combined)
