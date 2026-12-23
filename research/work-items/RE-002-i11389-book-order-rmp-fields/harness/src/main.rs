//! RE-002 (11389), MIT: msgpack Serialize of the order-book resting order (keys p n i r O P u t c o).
use primitive_types::H160;
use serde::{Serialize, Serializer};
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

#[derive(Serialize, Clone, Copy, Default)]
pub struct Sz(pub u64);
impl Sz { pub fn is_zero(&self) -> bool { self.0 == 0 } }

#[derive(Serialize, Clone, Copy)]
pub enum Tif { Alo, Ioc, Gtc, FrontendMarket, LiquidationMarket }

/// Stand-in for the order core (0xb8 bytes); its serializer is the out-of-line callee of the c writer.
#[derive(Clone)]
pub struct OrderCore(pub [u64; 20], pub Option<u64>, pub u32, pub bool);
impl Serialize for OrderCore {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut q = s.serialize_seq(Some(self.0.len() + 3))?;
        for x in self.0.iter() { q.serialize_element(x)?; }
        q.serialize_element(&self.1)?;
        q.serialize_element(&self.2)?;
        q.serialize_element(&self.3)?;
        q.end()
    }
}

#[derive(Serialize, Clone, Copy)]
pub struct PriorityRate(pub u32);

fn is_false(b: &bool) -> bool { !*b }

#[allow(non_snake_case)]
#[derive(Serialize, Clone)]
pub struct BookOrder {
    #[serde(rename = "p", skip_serializing_if = "Option::is_none")] pub prev_key: Option<u64>,
    #[serde(rename = "n", skip_serializing_if = "Option::is_none")] pub next_key: Option<u64>,
    #[serde(rename = "i", skip_serializing_if = "is_false")] pub is_position_tpsl: bool,
    #[serde(rename = "r", skip_serializing_if = "Sz::is_zero")] pub resting_sz: Sz,
    #[serde(rename = "O", skip_serializing_if = "Sz::is_zero")] pub orig_sz: Sz,
    #[serde(rename = "P", skip_serializing_if = "Option::is_none")] pub priority_rate: Option<PriorityRate>,
    #[serde(rename = "u")] pub user: H160,
    #[serde(rename = "t")] pub tif: Option<Tif>,
    #[serde(rename = "c")] pub core: OrderCore,
    #[serde(rename = "o")] pub oid: u64,
}

#[derive(Serialize)]
pub enum Entry<T> { Vacant(usize), Occupied(T) }
#[derive(Serialize)]
pub struct Slab<T> { pub e: Vec<Entry<T>>, pub l: usize, pub n: usize }

#[inline(never)]
fn write_slab(s: &Slab<BookOrder>) -> Vec<u8> {
    rmp_serde::to_vec_named(s).unwrap()
}

#[inline(never)]
fn write_one(o: &Option<BookOrder>) -> Vec<u8> {
    rmp_serde::to_vec_named(o).unwrap()
}

#[inline(never)]
fn write_vec(o: &Vec<BookOrder>) -> Vec<u8> {
    rmp_serde::to_vec_named(o).unwrap()
}

fn main() {
    let n = std::env::args().count() as u64;
    let o = BookOrder {
        prev_key: if n > 1 { Some(n) } else { None }, next_key: None, is_position_tpsl: n > 2, resting_sz: Sz(n), orig_sz: Sz(n),
        priority_rate: if n > 3 { Some(PriorityRate(n as u32)) } else { None }, user: H160::repeat_byte(n as u8),
        tif: if n > 4 { Some(Tif::Gtc) } else { None }, core: OrderCore([n; 20], if n > 8 { Some(n) } else { None }, n as u32, n > 6), oid: n,
    };
    let one = std::hint::black_box(Some(o.clone()));
    let o2 = o.clone();
    let s = std::hint::black_box(Slab { e: vec![Entry::Occupied(o), Entry::Vacant(n as usize)], l: 1, n: 2 });
    let v = std::hint::black_box(vec![o2]);
    std::hint::black_box((write_slab(&s), write_one(&one), write_vec(&v)));
}
