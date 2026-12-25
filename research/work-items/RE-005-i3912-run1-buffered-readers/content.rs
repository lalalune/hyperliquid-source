use node115_alt_trading_action_deserialize::{
    deploy::SpotDeployAction,
    payloads::{evm_raw_tx::EvmRawTxAction, set_global::SetGlobalAction},
    user::UserOutcomeAction,
};
use rmp_serde::decode::Error as R;
use serde::__private229::de::{Content, ContentDeserializer};
use serde::Deserialize;
use serde_json::Error as J;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[inline(never)]
fn read<'de, T: Deserialize<'de>, E: serde::de::Error>(v: Content<'de>) -> Result<T, E> {
    T::deserialize(ContentDeserializer::<E>::new(v))
}
fn main() {
    black_box(read::<EvmRawTxAction, J> as fn(_) -> _);
    black_box(read::<EvmRawTxAction, R> as fn(_) -> _);
    black_box(read::<SpotDeployAction, R> as fn(_) -> _);
    black_box(read::<UserOutcomeAction, R> as fn(_) -> _);
    black_box(read::<SetGlobalAction, J> as fn(_) -> _);
    black_box(read::<SetGlobalAction, R> as fn(_) -> _);
}

// Tests run on locally compiled Rust only. Values use the names and field
// counts recovered at the original caller sites.
#[cfg(test)]
mod tests {
    use super::*;
    use Content::*;

    #[test]
    fn evm_map_and_sequence() {
        let v = read::<EvmRawTxAction, J>(Map(vec![(Str("data"), Str("0x01ff"))])).unwrap();
        assert_eq!(v.data.0 .0.as_ref(), &[1, 255]);
        let v = read::<EvmRawTxAction, R>(Seq(vec![Bytes(&[0, 1, 255])])).unwrap();
        assert_eq!(v.data.0 .0.as_ref(), &[0, 1, 255]);
        for value in [
            Seq(vec![]),
            Seq(vec![Bytes(&[]), Unit]),
            Map(vec![]),
            Unit,
            Map(vec![(Str("Data"), Bytes(&[]))]),
            Map(vec![(Str("data"), Str("0xgg"))]),
            Map(vec![(Str("data"), Bytes(&[])), (Str("data"), Bytes(&[]))]),
        ] {
            assert!(read::<EvmRawTxAction, J>(value).is_err());
        }
        let err = read::<EvmRawTxAction, R>(Map(vec![])).err().unwrap();
        assert!(err.to_string().contains("missing field `data`"));
    }

    #[test]
    fn defaults_skip_the_last_three_fields() {
        let global = read::<SetGlobalAction, J>(Seq(vec![Seq(vec![])])).unwrap();
        assert!(global.pxs.0 .0.is_empty());
        assert!(global.usdt_usdc_px.is_none() && global.native_px.is_none());
        assert!(read::<SetGlobalAction, J>(Map(vec![(Str("pxs"), Seq(vec![]))])).is_ok());
        for value in [
            Seq(vec![]),
            Map(vec![]),
            Map(vec![(Str("pxs"), Unit)]),
            Seq(vec![Seq(vec![]), Seq(vec![]), Unit, Unit, Unit]),
        ] {
            assert!(read::<SetGlobalAction, J>(value).is_err());
        }
    }

    #[test]
    fn singleton_enum_maps() {
        let key = "mergeQuestion";
        let value = Map(vec![(Str("question"), U64(4))]);
        assert!(read::<UserOutcomeAction, R>(Map(vec![(Str(key), value)])).is_ok());
        let deploy = Map(vec![(Str("label"), Str("demo"))]);
        assert!(read::<SpotDeployAction, R>(Map(vec![(Str("setDeployerLabel"), deploy)])).is_ok());
        for value in [Map(vec![]), Map(vec![(Str(key), Unit), (Str(key), Unit)])] {
            let err = read::<UserOutcomeAction, R>(value).err().unwrap();
            assert!(err.to_string().contains("map with a single key"));
        }
        let err = read::<SpotDeployAction, R>(Bool(true)).err().unwrap();
        assert!(err.to_string().contains("string or map"));
        for value in [Str("unknown"), String("unknown".into()), Map(vec![])] {
            assert!(read::<SpotDeployAction, R>(value).is_err());
        }
    }
}
