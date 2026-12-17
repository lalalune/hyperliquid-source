//! Clone of the outcome template instance, as used by node 115 OutcomeDeployOperation.
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Small maps are a ring buffer of rows, large ones a tree.
#[derive(Clone)]
pub enum Rows<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

#[derive(Clone)]
pub struct L1Map<K, V>(Rows<K, V>);

#[derive(Clone)]
pub struct UnvalidatedCollection<T>(T);

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Text(String);

/// Node layout: id at 0, deployer_fee_scale at 0x18, keyword_to_value at 0x30. Clone order is declaration order.
pub struct UnvalidatedTemplateInstance {
    pub id: Text,
    pub keyword_to_value: UnvalidatedCollection<L1Map<Text, Text>>,
    pub deployer_fee_scale: Text,
}

impl Clone for UnvalidatedTemplateInstance {
    // Spelled as derive(Clone) expands. The node keeps it out of line; this small caller would inline it.
    #[inline(never)]
    fn clone(&self) -> Self {
        UnvalidatedTemplateInstance {
            id: Clone::clone(&self.id),
            keyword_to_value: Clone::clone(&self.keyword_to_value),
            deployer_fee_scale: Clone::clone(&self.deployer_fee_scale),
        }
    }
}

/// Stand-in for the action enums that clone the struct from two arms.
#[derive(Clone)]
pub enum Action {
    Flag(String, u8),
    One(UnvalidatedTemplateInstance),
    Two(UnvalidatedTemplateInstance, Vec<u64>),
}

fn main() {
    black_box(<Action as Clone>::clone as fn(&Action) -> Action);
    black_box(<VecDeque<(Text, Text)> as Clone>::clone as fn(&_) -> _);
    black_box(<BTreeMap<Text, Text> as Clone>::clone as fn(&_) -> _);
}
