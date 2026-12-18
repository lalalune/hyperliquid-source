#![forbid(unsafe_code)]
use serde::Serialize;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum TwapStatus {
    Running {
        #[serde(rename = "twapId")]
        twap_id: u64,
    },
    Error(String),
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum OrderStatus {
    #[serde(rename_all = "camelCase")]
    Filled {
        total_sz: Quantity,
        avg_px: Quantity,
        oid: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        cloid: Option<Cloid>,
    },
    Resting {
        oid: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        cloid: Option<Cloid>,
    },
    WaitingForFill,
    WaitingForTrigger,
    Error(String),
}

pub struct Cloid([u8; 16]);
impl Serialize for Cloid {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        impl_serde::serialize::serialize_raw(&mut [0; 34], &self.0, s)
    }
}
pub struct Quantity(f64);
impl Serialize for Quantity {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&amount::format_amount(self.0))
    }
}
#[derive(Serialize)]
pub struct TwapOrder {
    status: TwapStatus,
}
type Json<'a> = &'a mut serde_json::Serializer<&'a mut Vec<u8>>;
type Named<'a> = &'a mut rmp_serde::Serializer<
    &'a mut Vec<u8>,
    rmp_serde::config::StructMapConfig<rmp_serde::config::DefaultConfig>,
>;
type Owned<'a> = &'a mut rmp_serde::Serializer<Vec<u8>>;
struct Displayed(u64);
impl Serialize for Displayed {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&self.0)
    }
}
fn main() {
    use std::hint::black_box as keep;
    macro_rules! emit {
        ($t:ty) => {{
            keep(<$t>::serialize::<Json> as *const ());
            keep(<$t>::serialize::<Named> as *const ());
            keep(<$t>::serialize::<Owned> as *const ());
        }};
    }
    emit!(OrderStatus);
    emit!(TwapOrder);
    keep(serde_json::to_vec::<Displayed> as fn(&_) -> _);
    keep(serde_json::to_vec_pretty::<Displayed> as fn(&_) -> _);
    keep(Vec::<u8>::reserve as fn(&mut _, usize));
    keep(Vec::<u64>::reserve as fn(&mut _, usize));
}
