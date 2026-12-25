use std::collections::{BTreeMap, VecDeque};
#[derive(Clone)]
pub enum Rep<K, V> { Small(VecDeque<(K, V)>), Big(BTreeMap<K, V>) }
#[derive(Clone)]
pub struct W<K, V>(pub Rep<K, V>);
