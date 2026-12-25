//! Records of the exchange state written through serde_json 1.0.154's PrettyFormatter. The program is compiled, never run.
//! `Others`, `Others2`, `close` and the tables of single types are extra users of library functions; they decide what stays a
//! separate function. `cent` and `lev` are two more of them that only one of the two builds has.
#![allow(unexpected_cfgs, dead_code)]
use serde::{ser::SerializeMap, Serialize};
use serde_json::ser::{CompactFormatter, Compound, PrettyFormatter};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod defaults;
mod numbers;
mod parts;
mod risk;
mod types;
use numbers::*;
use types::*;

type Ps<'a> = serde_json::Serializer<&'a mut Vec<u8>, PrettyFormatter<'a>>;
type Cs<'a> = serde_json::Serializer<&'a mut Vec<u8>, CompactFormatter>;
type P<'a> = Compound<'a, &'a mut Vec<u8>, PrettyFormatter<'a>>;
type C<'a> = Compound<'a, &'a mut Vec<u8>, CompactFormatter>;

/// The address of each writer is kept, so that it stays a separate function whatever its callers do.
struct Keep(#[allow(dead_code)] *const ());
unsafe impl Sync for Keep {}
macro_rules! pretty { ($n:ident: $($t:ty;)*) => { #[used] static $n: &[Keep] = &[$( Keep(<$t as Serialize>::serialize::<&'static mut Ps<'static>> as *const ()), )*]; } }
macro_rules! compact { ($n:ident: $($t:ty;)*) => { #[used] static $n: &[Keep] = &[$( Keep(<$t as Serialize>::serialize::<&'static mut Cs<'static>> as *const ()), )*]; } }
macro_rules! entries { ($n:ident $c:ident: $($t:ty;)*) => { #[used] static $n: &[Keep] = &[$( Keep(<$c<'static> as SerializeMap>::serialize_entry::<str, $t> as *const ()), )*]; } }

pretty! { RECORDS: risk::Clearinghouse; risk::Bridge; risk::FundingRates; risk::Since; risk::Position; }
entries! { EN P: u64; Wei; Ntl; Factor; Table; bool; f64; String; risk::Time; }
#[cfg(cent)]
entries! { CE C: u64; Wei; Ntl; Factor; Table; bool; f64; String; }
#[cfg(lev)]
pretty! { LE: risk::Margin; }
pretty! { RE: risk::Release; }
pretty! { OT: risk::Others; }
pretty! { OP: risk::Others2; }
pretty! { DE: risk::Delta; }
pretty! { UP: u32; }
compact! { UC: u32; }
pretty! { ST: Stamp; }
#[used]
static CLOSE: Keep = Keep(risk::close as *const ());

fn main() {}
