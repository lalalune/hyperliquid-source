//! Two records of the exchange state written through serde_json 1.0.154's PrettyFormatter. The program is compiled, never run.
//! The `#[cfg(NAME)]` parts are extra users of library functions; they decide what stays a separate function.
#![allow(unexpected_cfgs, dead_code)]
use serde::{ser::SerializeMap, Serialize};
use serde_json::ser::{Compound, PrettyFormatter};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(fill)]
mod filler;
mod numbers;
mod orders;
mod parts;
mod risk;
mod spot;
mod state;
use numbers::*;

type Ps<'a> = serde_json::Serializer<&'a mut Vec<u8>, PrettyFormatter<'a>>;
type P<'a> = Compound<'a, &'a mut Vec<u8>, PrettyFormatter<'a>>;

/// The address of each writer is kept, so that it stays a separate function whatever its callers do.
struct Keep(#[allow(dead_code)] *const ());
unsafe impl Sync for Keep {}
macro_rules! pretty { ($n:ident: $($t:ty;)*) => { #[used] static $n: &[Keep] = &[$( Keep(<$t as Serialize>::serialize::<&'static mut Ps<'static>> as *const ()), )*]; } }
macro_rules! entries { ($n:ident: $($t:ty;)*) => { #[used] static $n: &[Keep] = &[$( Keep(<P<'static> as SerializeMap>::serialize_entry::<str, $t> as *const ()), )*]; } }

pretty! { SPOT: spot::Spot; }
pretty! { CANCEL: state::Cancel; }
#[cfg(ent)]
entries! { EN: u64; Wei; Ntl; Factor; Table; bool; f64; String; risk::Time; }
#[cfg(ent2)]
entries! { EN2: orders::Size; state::Px; state::Sz; state::Day; }
#[cfg(ent4)]
entries! { EN4: parts::List<4, 45>; parts::List<3, 56>; parts::List<3, 57>; parts::List<23, 71>; parts::List<23, 73>; }
#[cfg(othv)]
pretty! { OTHV: orders::Other; }

fn main() {
    #[cfg(fill)]
    filler::all(std::env::args().count());
}
