pub struct TrailingStopOrderAction {
    pub asset: Asset,
    pub is_buy: bool,
    pub sz: String,
    pub reduce_only: bool,
    pub retracement: RetracementWire,
    pub activation_px: Option<Unvalidated<DecimalString>>,
}

impl<'de> Deserialize<'de> for TrailingStopOrderAction {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::__private229::de::missing_field;
        use serde::de::{Error, MapAccess, SeqAccess, Visitor};
        enum Field {
            Asset,
            IsBuy,
            Sz,
            ReduceOnly,
            Retracement,
            ActivationPx,
        }
        const NAMES: &[&str] = &[
            "asset",
            "isBuy",
            "sz",
            "reduceOnly",
            "retracement",
            "activationPx",
        ];
        struct Key;
        impl<'de> Deserialize<'de> for Field {
            #[inline]
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                d.deserialize_identifier(Key)
            }
        }
        impl<'de> Visitor<'de> for Key {
            type Value = Field;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("field identifier")
            }
            fn visit_u64<E: Error>(self, i: u64) -> Result<Field, E> {
                match i {
                    0 => Ok(Field::Asset),
                    1 => Ok(Field::IsBuy),
                    2 => Ok(Field::Sz),
                    3 => Ok(Field::ReduceOnly),
                    4 => Ok(Field::Retracement),
                    5 => Ok(Field::ActivationPx),
                    _ => Err(E::invalid_value(
                        serde::de::Unexpected::Unsigned(i),
                        &"field index 0 <= i < 6",
                    )),
                }
            }
            fn visit_str<E: Error>(self, k: &str) -> Result<Field, E> {
                match k {
                    "asset" => Ok(Field::Asset),
                    "isBuy" => Ok(Field::IsBuy),
                    "sz" => Ok(Field::Sz),
                    "reduceOnly" => Ok(Field::ReduceOnly),
                    "retracement" => Ok(Field::Retracement),
                    "activationPx" => Ok(Field::ActivationPx),
                    _ => Err(E::unknown_field(k, NAMES)),
                }
            }
            fn visit_bytes<E: Error>(self, k: &[u8]) -> Result<Field, E> {
                match k {
                    b"asset" => Ok(Field::Asset),
                    b"isBuy" => Ok(Field::IsBuy),
                    b"sz" => Ok(Field::Sz),
                    b"reduceOnly" => Ok(Field::ReduceOnly),
                    b"retracement" => Ok(Field::Retracement),
                    b"activationPx" => Ok(Field::ActivationPx),
                    _ => Err(E::unknown_field(&String::from_utf8_lossy(k), NAMES)),
                }
            }
        }

        struct Stop;
        impl<'de> Visitor<'de> for Stop {
            type Value = TrailingStopOrderAction;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("struct TrailingStopOrderAction")
            }

            #[inline]
            fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<Self::Value, S::Error> {
                macro_rules! next {
                    ($i:literal, $t:ty) => {
                        match seq.next_element::<$t>()? {
                            Some(v) => v,
                            None => {
                                return Err(Error::invalid_length(
                                    $i,
                                    &"struct TrailingStopOrderAction with 6 elements",
                                ))
                            }
                        }
                    };
                }
                let asset = next!(0, Asset);
                let is_buy = next!(1, bool);
                let sz = next!(2, Unvalidated<DecimalString>).0 .0;
                let reduce_only = next!(3, bool);
                let retracement = next!(4, RetracementWire);
                let activation_px = next!(5, Option<Unvalidated<DecimalString>>);
                Ok(TrailingStopOrderAction {
                    asset,
                    is_buy,
                    sz,
                    reduce_only,
                    retracement,
                    activation_px,
                })
            }

            #[inline]
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                macro_rules! fields {
                    ($($key:ident $name:ident $wire:literal $value:expr),*) => {{
                        $(let mut $name = None;)*
                        while let Some(key) = map.next_key::<Field>()? {
                            match key {
                                $(Field::$key => {
                                    if $name.is_some() { return Err(Error::duplicate_field($wire)); }
                                    $name = Some($value);
                                })*
                            }
                        }
                        $(let $name = match $name {
                            Some(v) => v,
                            None => missing_field($wire)?,
                        };)*
                        Ok(TrailingStopOrderAction { $($name),* })
                    }}
                }
                fields! {
                    Asset asset "asset" map.next_value::<Asset>()?,
                    IsBuy is_buy "isBuy" map.next_value::<bool>()?,
                    Sz sz "sz" map.next_value::<Unvalidated<DecimalString>>()?.0.0,
                    ReduceOnly reduce_only "reduceOnly" map.next_value::<bool>()?,
                    Retracement retracement "retracement" map.next_value::<RetracementWire>()?,
                    ActivationPx activation_px "activationPx" map.next_value::<Option<Unvalidated<DecimalString>>>()?
                }
            }
        }
        d.deserialize_struct(
            "TrailingStopOrderAction",
            &[
                "asset",
                "isBuy",
                "sz",
                "reduceOnly",
                "retracement",
                "activationPx",
            ],
            Stop,
        )
    }
}
