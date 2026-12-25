"""derive.py exchange|evm DEST [plain]: copy a decoder harness of an earlier packet and add one restore function.

exchange: RE-008-fam-a-order-decoders/state plus exchange_restore.rs (0x3c2e860)
evm:      RE-008-alt-state-type-decoders/harness/evm plus evm_restore.rs (0x434b9f0)

Both get two wrappers whose own `Drop` frees a tree: `Tree` on the large side of `L1Map`, as in
RE-009-node115-owned-tree-map-readers, and `OwnedSet` around the sets named below. `plain` leaves the wrappers out.
"""
import re
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
SOURCES = {'exchange': 'RE-008-fam-a-order-decoders/state', 'evm': 'RE-008-alt-state-type-decoders/harness/evm'}
TREE = '''
/// The large side of `L1Map`. The wrapper frees the tree through its own `Drop`.
#[repr(transparent)]
struct Tree<K, V>(std::mem::ManuallyDrop<BTreeMap<K, V>>);
impl<K, V> Drop for Tree<K, V> {
    #[allow(unsafe_code)]
    fn drop(&mut self) { unsafe { std::mem::ManuallyDrop::drop(&mut self.0) } }
}
'''
SET = '''
/// A set whose tree is freed by the wrapper's own `Drop`.
#[repr(transparent)]
pub struct OwnedSet<T>(std::mem::ManuallyDrop<std::collections::BTreeSet<T>>);
impl<T> Default for OwnedSet<T> { fn default() -> Self { OwnedSet(std::mem::ManuallyDrop::new(Default::default())) } }
impl<T> Drop for OwnedSet<T> {
    #[allow(unsafe_code)]
    fn drop(&mut self) { unsafe { std::mem::ManuallyDrop::drop(&mut self.0) } }
}
impl<'de, T: Deserialize<'de> + Ord> Deserialize<'de> for OwnedSet<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { Ok(OwnedSet(std::mem::ManuallyDrop::new(Deserialize::deserialize(d)?))) }
}
'''
PLAIN_SET = '\n/// Control: the bare set.\npub type OwnedSet<T> = std::collections::BTreeSet<T>;\n'
ROWS = '''impl<K, V> L1Map<K, V> {
    /// All rows by value, in key order.
    #[inline(never)]
    pub fn into_rows(self) -> Vec<(K, V)> {
        match self.store { Store::Small(ring) => ring.into_iter().collect(), Store::Large(tree) => tree%s.into_iter().collect() }
    }
}
/// serde's preallocation bound'''
TAKE = '''
impl<K, V> Tree<K, V> {
    #[allow(unsafe_code)]
    fn into_map(self) -> BTreeMap<K, V> { let mut me = std::mem::ManuallyDrop::new(self); unsafe { std::mem::ManuallyDrop::take(&mut me.0) } }
}
'''


def rep(text, old, new):
    assert text.count(old) == 1, (old, text.count(old))
    return text.replace(old, new)


def edit(path, *pairs, tail=''):
    text = path.read_text()
    for old, new in pairs:
        text = rep(text, old, new)
    path.write_text(text + tail)


def tree(path, plain, take=''):
    if not plain:
        edit(path, ('Large(BTreeMap<K, V>)', 'Large(Tree<K, V>)'),
             ('Store::Large(rows.into_iter().collect())', 'Store::Large(Tree(std::mem::ManuallyDrop::new(rows.into_iter().collect())))'),
             tail=TREE + take)


def exchange(d, plain):
    src = d / 'l/src'
    shutil.copy(HERE / 'exchange_restore.rs', src / 'restore.rs')
    tree(src / 'lib.rs', plain, TAKE)
    edit(src / 'lib.rs', ("/// serde's preallocation bound", ROWS % ('' if plain else '.into_map()')),
         ('pub mod exchange;', 'pub mod exchange;\n#[cfg(feature = "exchange")] pub mod restore;'),
         ('pub allowed_validators: std::collections::BTreeSet<Validator>', 'pub allowed_validators: OwnedSet<Validator>'),
         tail=(PLAIN_SET if plain else SET) + '''/// Address of a precompiled contract.
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Precompile(pub H160);
''')
    edit(src / 'exchange.rs', ('disabled_precompiles: BTreeSet<Address>', 'disabled_precompiles: OwnedSet<Precompile>'),
         ('pub unread_4278: std::cell::OnceCell<u64>', 'pub unread_4278: Option<Box<dyn std::any::Any + Send>>'),
         ('use_it::<Exchange>(b); }', 'use_it::<Exchange>(b); restore::run(b); }'))


def evm(d, plain):
    src = d / 'l/src'
    shutil.copy(HERE / 'evm_restore.rs', src / 'restore.rs')
    shutil.copy(HERE / 'evm_main.rs', d / 'b/src/restore.rs')
    tree(src / 'state.rs', plain)
    # nothing in the node iterates this map by value: its drop at 0x3936850 holds the only copy of the walk
    edit(src / 'lib.rs', ('pub mod state;', 'pub mod state;\n#[cfg(not(feature = "wire-only"))]\npub mod restore;'),
         ('    state::walk::<U256, B256>(std::hint::black_box(Default::default()));\n', ''))
    edit(src / 'node.rs', ('pub disabled_core_writer_actions: BTreeSet<(u8, usize)>', 'pub disabled_core_writer_actions: OwnedSet<(u8, usize)>'),
         tail=PLAIN_SET if plain else SET)
    edit(d / 'b/src/main.rs', ('fn main() {', 'mod restore;\nfn main() {'),
         ('    if a.len() > 1 {', '    if a.len() > 2 { restore::run(a[2].as_bytes()); }\n    if a.len() > 1 {'))


kind, dest = sys.argv[1], Path(sys.argv[2])
source = (ITEMS / SOURCES[kind]).resolve()
shutil.copytree(source, dest, ignore=shutil.ignore_patterns('target'))
manifest = dest / 'Cargo.toml'
manifest.write_text(re.sub(r'path = "((?:\.\./)+[^"]+)"', lambda m: f'path = "{(source / m[1]).resolve()}"', manifest.read_text()))
dict(exchange=exchange, evm=evm)[kind](dest, 'plain' in sys.argv[3:])
