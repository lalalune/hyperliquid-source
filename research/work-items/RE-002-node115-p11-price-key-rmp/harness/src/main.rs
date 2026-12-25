// Derived Serialize for the oracle price key enum written into MessagePack through
// &mut rmp_serde::Serializer: map {"s": source} or {"p": [index, kind]}.
// Names and wire forms come from node 115 (see the packet README); the type names are ours.
// Each type sits in its own module, so rustc places their serializers in separate codegen units.
use std::hint::black_box;

pub mod kind {
    #[derive(serde::Serialize, Clone, Copy)]
    pub enum SpotMarkKind {
        Spot,
        Mark,
        ExternalPerp,
    }
}

pub mod source {
    #[derive(serde::Serialize, Clone, Copy)]
    pub enum PxSource {
        #[serde(rename = "usdtUsdcPx")]
        UsdtUsdcPx,
        #[serde(rename = "nativePx")]
        NativePx,
    }
}

pub mod key {
    use super::{kind::SpotMarkKind, source::PxSource};

    #[derive(serde::Serialize, Clone, Copy)]
    pub enum PriceKey {
        #[serde(rename = "s")]
        S(PxSource),
        #[serde(rename = "p")]
        P(u64, SpotMarkKind),
    }
}

pub mod duration {
    #[derive(serde::Serialize)]
    pub struct PriceErrorDuration {
        pub err_duration: f64,
        pub first_err_time: Option<String>,
        pub last_err_time: Option<String>,
    }
}

fn pin_ser<T: serde::Serialize, S: serde::Serializer>() {
    let f: fn(&T, S) -> Result<S::Ok, S::Error> = <T as serde::Serialize>::serialize::<S>;
    black_box(f);
}

fn pin_all<T: serde::Serialize>() {
    pin_ser::<T, &mut rmp_serde::Serializer<Vec<u8>>>();
    pin_ser::<T, &mut rmp_serde::Serializer<&mut Vec<u8>>>();
}

fn main() {
    pin_all::<key::PriceKey>();
    pin_all::<kind::SpotMarkKind>();
    pin_all::<source::PxSource>();
    let v: Vec<(key::PriceKey, duration::PriceErrorDuration)> = black_box(Vec::new());
    let _ = black_box(rmp_serde::to_vec(&v));
}
