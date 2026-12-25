//! The compact JSON writer of the peer address type. `Text` and `Entry` are other users of the string writer; `pad` holds
//! unrelated functions that set the unit layout. Names other than the variant `Ip` are stand-ins.
use serde::Serialize;
use std::{hint::black_box, net::{IpAddr, Ipv4Addr, SocketAddr}};
#[global_allocator] static HEAP: heap::J = heap::J;
#[derive(Serialize)] pub enum NodeIp { Ip(Ipv4Addr) }
/// Text through `collect_str`, as serde does for times and numbers with a Display form.
pub struct Text(u64);
impl Serialize for Text { fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_str(&self.0) } }
#[derive(Serialize)] pub struct Entry { name: String, text: Text }
type Json<'a> = &'a mut serde_json::Serializer<&'a mut Vec<u8>>;
type Pretty<'a> = &'a mut serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;
fn main() {
    pad::keep();
    black_box(NodeIp::serialize::<Json> as *const ());
    black_box(Ipv4Addr::serialize::<Json> as *const ());
    black_box(Ipv4Addr::serialize::<Pretty> as *const ());
    black_box(serde_json::to_vec::<SocketAddr> as *const ());
    black_box(Text::serialize::<Json> as *const ());
    black_box(Entry::serialize::<Json> as *const ());
    black_box(serde_json::to_vec::<IpAddr> as *const ());
}
mod pad { #[inline(never)] pub fn f<const N: usize>(n: usize, a: &[[u32; N]], y: [u32; N]) -> (Vec<[u32; N]>, Vec<[u32; N]>) { let mut v = vec![y; n]; v.extend_from_slice(a); v.insert(n / 2, a[0]); v.swap_remove(n / 3); v.resize(n * 2, y); let w = v.split_off(n); v.truncate(n); (v, w) }
#[inline(never)] pub fn keep() { std::hint::black_box([f::<1> as *const (), f::<2> as *const (), f::<3> as *const (), f::<4> as *const (), f::<5> as *const (), f::<6> as *const (), f::<7> as *const (), f::<8> as *const (), f::<9> as *const (), f::<10> as *const (), f::<11> as *const (), f::<12> as *const (), f::<13> as *const (), f::<14> as *const (), f::<15> as *const (), f::<16> as *const (), f::<17> as *const (), f::<18> as *const (), f::<19> as *const (), f::<20> as *const (), f::<21> as *const (), f::<22> as *const (), f::<23> as *const (), f::<24> as *const (), f::<25> as *const (), f::<26> as *const (), f::<27> as *const (), f::<28> as *const (), f::<29> as *const (), f::<30> as *const (), f::<31> as *const (), f::<32> as *const (), f::<33> as *const (), f::<34> as *const (), f::<35> as *const (), f::<36> as *const (), f::<37> as *const (), f::<38> as *const (), f::<39> as *const (), f::<40> as *const ()]); } }
