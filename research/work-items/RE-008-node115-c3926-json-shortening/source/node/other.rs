//! Scaffolding: bulk for the units of the iterator adapters, as in a larger crate. It only decides how rustc splits
//! the crate into 3 units; none of it is linked and none of it is evidence about #115.
use serde_json::{Map, Value};
fn visit<const N: u64>(v: Map<String, Value>, out: &mut Vec<(u64, String)>) {
    v.into_iter().map(|(s, _)| (s.len() as u64 ^ N, s)).for_each(|x| if x.0 > N { out.push(x) });
}
fn convert<const N: u32>(v: Vec<String>) -> Vec<String> {
    v.into_iter().map(|mut s| { s.push(char::from_u32(N).unwrap()); s }).collect()
}
pub fn visits(v: &Map<String, Value>, out: &mut Vec<(u64, String)>) {
    visit::<0>(v.clone(), out);
}
macro_rules! each { ($v:ident: $($n:literal)*) => { $($v = convert::<$n>($v);)* } }
pub fn converts(mut v: Vec<String>) -> Vec<String> {
    each!(v: 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89);
    v
}
