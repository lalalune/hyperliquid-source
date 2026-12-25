use node115_alt_trading_action_serialize::types::Tif;
use serde::ser::SerializeStruct;
type Encoder = rmp_serde::Serializer<Vec<u8>>;
type Fields<'a> = <&'a mut Encoder as serde::Serializer>::SerializeStruct;
#[inline(never)]
fn time_field(
    fields: &mut Fields<'_>,
    key: &'static str,
    value: &Option<Tif>,
) -> Result<(), rmp_serde::encode::Error> {
    fields.serialize_field(key, value)
}
#[no_mangle]
pub fn reserve_words(words: &mut Vec<u64>, additional: usize) {
    words.reserve(additional)
}

#[no_mangle]
pub fn record(
    key: &'static str,
    s: &mut Encoder,
    value: &Option<Tif>,
) -> Result<(), rmp_serde::encode::Error> {
    use serde::Serializer;
    let mut obj = s.serialize_struct("Order", 1)?;
    time_field(&mut obj, key, value)?;
    obj.end()
}
#[no_mangle]
pub fn writer<'a>() -> fn(&'a Tif, &'a mut Encoder) -> Result<(), rmp_serde::encode::Error> {
    <Tif as serde::Serialize>::serialize::<&'a mut Encoder>
}

// Copied into the temporary test tree from the assigned crate by verify.py.
#[cfg(test)]
#[allow(dead_code, unused_attributes)]
mod codec;

#[test]
fn wire() {
    #[derive(serde::Serialize)]
    struct One {
        tif: Option<Tif>,
    }
    use codec::Tif as C;
    for (wire, local) in [
        (None, None),
        (Some(Tif::Alo), Some(C::Alo)),
        (Some(Tif::Ioc), Some(C::Ioc)),
        (Some(Tif::Gtc), Some(C::Gtc)),
        (Some(Tif::FrontendMarket), Some(C::FrontendMarket)),
        (Some(Tif::LiquidationMarket), Some(C::LiquidationMarket)),
    ] {
        let mut encoder = Encoder::new(Vec::new());
        record("tif", &mut encoder, &wire).unwrap();
        let positional = encoder.into_inner();
        let named = rmp_serde::to_vec_named(&One { tif: wire }).unwrap();
        for (mode, expected) in [(true, named), (false, positional)] {
            for spare in [0, 4, 32] {
                let mut out = Vec::with_capacity(1 + spare);
                out.push(if mode { 0x81 } else { 0x91 });
                assert_eq!(
                    C::write_optional_field(local, mode, &mut out),
                    codec::SERIALIZE_OK_WORD
                );
                assert_eq!(out, expected);
            }
            println!("wire {local:?} named={mode} {expected:02x?}");
        }
    }
}
