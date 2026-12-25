// Drivers appended to sort.rs of RE-001-node115-evm-pool-trim-order. They only decide the codegen units.
use std::collections::BTreeMap;
pub fn scol(v:Vec<Row>)->BTreeMap<[u8;20],Row>{ v.into_iter().map(|r| (r.3,r)).collect() }
pub fn sdrop(v:Vec<Row>){ drop(v) }
pub fn sdropt(v:Vec<Tx>){ drop(v) }
pub struct It(pub Time,pub Tx);
pub fn sitem(v:&mut [It]){ v.sort_by_key(|x| Reverse(order::nonce(&x.1))) }
pub fn smax(v:&[Row],b:u64)->Option<&Row>{ v.iter().max_by_key(|r| tip(&r.0,b)) }
pub fn spush(v:&mut Vec<Row>,r:Row){ v.push(r) }
pub fn strunc(v:&mut Vec<Row>,b:u64){ trim(v,b); v.truncate(5000); }
