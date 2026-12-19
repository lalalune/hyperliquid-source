//! MIT. #115 Fill writer probe. Nested serializers model layout and call boundaries only.
#![allow(dead_code)]
#[inline(never)]
fn count(a: &Number, b: &Number, c: &Number) -> usize {
    (!a.zero()) as usize + (!b.zero()) as usize + (!c.zero()) as usize
}
use serde::{
    ser::{SerializeMap, SerializeStruct},
    Serialize, Serializer,
};
use std::hint::black_box as keep;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
struct Number(f64);
impl Serialize for Number {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&self.0)
    }
}
// Layout models for fixed-width hex fields.
struct Hex<const N: usize>([u8; N]);
impl<const N: usize> Serialize for Hex<N> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use std::fmt::Write;
        let mut text = String::from("0x");
        for b in self.0 {
            write!(&mut text, "{b:02x}").unwrap();
        }
        s.serialize_str(&text)
    }
}
impl Number {
    fn zero(&self) -> bool {
        let x = self.0.to_bits();
        let sign = 1u64 << 63;
        (if x & sign == 0 { x | sign } else { !x }).abs_diff(sign) == 0
    }
}
#[derive(Serialize)]
enum Side {
    B,
    A,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
enum Method {
    Market,
    Backstop,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Liquidation {
    #[serde(skip_serializing_if = "Option::is_none")]
    liquidated_user: Option<Hex<20>>,
    mark_px: Number,
    method: Method,
}
#[repr(C)]
struct Fill {
    twap_id: Option<u64>,
    priority_gas: Option<Gas>,
    coin: Coin,
    dir: String,
    fee_token: Coin,
    liquidation: Option<Liquidation>,
    px: Number,
    sz: Number,
    time: u64,
    start_position: Number,
    closed_pnl: Number,
    hash: Hex<32>,
    oid: Oid,
    fee: Number,
    builder_fee: Number,
    tid: u64,
    fee_trial_escrow: Number,
    deployer_fee: Number,
    side: Side,
    crossed: bool,
    cloid: Option<Hex<16>>,
    builder: Option<Hex<20>>,
}
#[derive(Serialize)]
struct Oid(u64);
#[derive(Serialize)]
struct Gas(u64);
#[derive(Serialize)]
struct Coin(String);
const _: () = assert!(std::mem::offset_of!(Fill, builder) == 0x113);
const _: () = assert!(std::mem::size_of::<Fill>() == 0x128);
const _: () = assert!(std::mem::offset_of!(Liquidation, method) == 0x1d);
#[inline(never)]
fn field<M: SerializeStruct, T: Serialize>(
    s: &mut M,
    k: &'static str,
    v: &T,
) -> Result<(), M::Error> {
    s.serialize_field(k, v)
}
impl Serialize for Fill {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut z = s.serialize_struct(
            "Fill",
            15 + count(
                &self.builder_fee,
                &self.fee_trial_escrow,
                &self.deployer_fee,
            ) + self.cloid.is_some() as usize
                + self.liquidation.is_some() as usize
                + self.builder.is_some() as usize
                + self.priority_gas.is_some() as usize,
        )?;
        macro_rules! put {
            ($k:literal,$x:ident) => {
                z.serialize_field($k, &self.$x)?
            };
        }
        put!("coin", coin);
        put!("px", px);
        put!("sz", sz);
        put!("side", side);
        put!("time", time);
        put!("startPosition", start_position);
        put!("dir", dir);
        put!("closedPnl", closed_pnl);
        field(&mut z, "hash", &self.hash)?;
        put!("oid", oid);
        put!("crossed", crossed);
        put!("fee", fee);
        if !self.builder_fee.zero() {
            put!("builderFee", builder_fee);
        }
        put!("tid", tid);
        if self.cloid.is_some() {
            put!("cloid", cloid);
        }
        if self.liquidation.is_some() {
            field(&mut z, "liquidation", &self.liquidation)?;
        }
        field(&mut z, "feeToken", &self.fee_token)?;
        if !self.fee_trial_escrow.zero() {
            put!("feeTrialEscrow", fee_trial_escrow);
        }
        if self.builder.is_some() {
            put!("builder", builder);
        }
        put!("twapId", twap_id);
        if !self.deployer_fee.zero() {
            put!("deployerFee", deployer_fee);
        }
        if self.priority_gas.is_some() {
            put!("priorityGas", priority_gas);
        }
        z.end()
    }
}
fn main() {
    keep(count as *const ());
    type Compact<'a> = &'a mut serde_json::Serializer<&'a mut Vec<u8>>;
    type M<'a> = <Compact<'a> as Serializer>::SerializeMap;
    keep(Fill::serialize::<Compact> as *const ());
    macro_rules! entry {
        ($($t:ty),*) => {
            $(keep(<M as SerializeMap>::serialize_entry::<str,$t> as *const ());)*
        }
    }
    entry!(
        Coin,
        Option<Gas>,
        Number,
        Side,
        String,
        u64,
        Oid,
        bool,
        Option<Hex<16>>,
        Option<Hex<20>>,
        Option<u64>,
        Option<Liquidation>,
        Hex<32>
    );
    keep(Vec::<u8>::extend_from_slice as *const ());
    keep(Vec::<u8>::reserve as *const ());
    keep(Vec::<u64>::reserve as *const ());
}
