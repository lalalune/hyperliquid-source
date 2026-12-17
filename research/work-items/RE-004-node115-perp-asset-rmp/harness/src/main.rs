#![forbid(unsafe_code)]
use serde::{Serialize, Serializer};
use std::{fs::File, io::BufWriter};
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
enum MarginMode {
    Normal,
    NoCross,
    StrictIsolated,
}
struct MarginTableId(u32);
#[inline(never)]
pub fn write_id<S: Serializer>(
    encoder: S,
    name: &'static str,
    id: &u32,
) -> Result<S::Ok, S::Error> {
    encoder.serialize_newtype_struct(name, id)
}
impl Serialize for MarginTableId {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        write_id(s, "MarginTableId", &self.0)
    }
}
#[repr(C)]
struct Asset {
    coin: Text,
    oracle_px: Text,
    margin_table_id: MarginTableId,
    margin_mode: MarginMode,
    sz_decimals: u8,
}
impl Serialize for Asset {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut fields = s.serialize_struct("Asset", 5)?;
        fields.serialize_field("coin", &self.coin)?;
        fields.serialize_field("szDecimals", &self.sz_decimals)?;
        fields.serialize_field("oraclePx", &self.oracle_px)?;
        fields.serialize_field("marginTableId", &self.margin_table_id)?;
        fields.serialize_field("marginMode", &self.margin_mode)?;
        fields.end()
    }
}
// Keep the newtype boundary and each writer monomorphization observable.
fn pin<T: Serialize, S: Serializer>() {
    std::hint::black_box(write_id::<S> as fn(S, &'static str, &u32) -> Result<S::Ok, S::Error>);
    std::hint::black_box(T::serialize::<S> as fn(&T, S) -> Result<S::Ok, S::Error>);
}
fn main() {
    // Exercise reserve for rows as well as bytes to retain the generic layout arguments.
    std::hint::black_box(Vec::<Asset>::reserve as fn(&mut Vec<Asset>, usize));
    use rmp_serde::config::{DefaultConfig, StructMapConfig};
    use rmp_serde::Serializer as R;
    pin::<Asset, &mut R<Vec<u8>>>();
    pin::<Asset, &mut R<&mut Vec<u8>>>();
    pin::<Asset, &mut R<&mut BufWriter<File>>>();
    pin::<Asset, &mut R<Vec<u8>, StructMapConfig<DefaultConfig>>>();
    pin::<Asset, &mut R<&mut Vec<u8>, StructMapConfig<DefaultConfig>>>();
    pin::<Asset, &mut R<&mut BufWriter<File>, StructMapConfig<DefaultConfig>>>();
    std::hint::black_box([
        MarginMode::Normal,
        MarginMode::NoCross,
        MarginMode::StrictIsolated,
    ]);
}
#[repr(transparent)]
// The zero-size Cell models a borrow that cannot be treated as frozen.
// It keeps the two string reads after the corresponding key writes.
struct Text(String, std::cell::Cell<()>);
impl Serialize for Text {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}
const _: () = {
    assert!(std::mem::offset_of!(Asset, coin) == 0);
    assert!(std::mem::offset_of!(Asset, oracle_px) == 24);
    assert!(std::mem::offset_of!(Asset, margin_table_id) == 48);
    assert!(std::mem::offset_of!(Asset, margin_mode) == 52);
    assert!(std::mem::offset_of!(Asset, sz_decimals) == 53);
};

#[cfg(test)]
mod tests {
    use super::*;
    fn string(out: &mut Vec<u8>, value: &str) {
        match value.len() {
            n @ 0..=31 => out.push(0xa0 | n as u8),
            n @ 32..=255 => out.extend([0xd9, n as u8]),
            256 => out.extend([0xda, 1, 0]),
            _ => unreachable!(),
        }
        out.extend(value.as_bytes());
    }
    #[test]
    fn names_variants_and_widths() {
        for (tag, mode_name) in ["normal", "noCross", "strictIsolated"]
            .into_iter()
            .enumerate()
        {
            for (size, sz, id) in [
                (0, 0, 0),
                (31, 127, 127),
                (32, 128, 255),
                (255, 254, 256),
                (256, 255, u32::MAX),
            ] {
                let coin = "x".repeat(size);
                let row = Asset {
                    coin: Text(coin.clone(), Default::default()),
                    sz_decimals: sz,
                    oracle_px: Text("0.50".into(), Default::default()),
                    margin_table_id: MarginTableId(id),
                    margin_mode: match tag {
                        0 => MarginMode::Normal,
                        1 => MarginMode::NoCross,
                        _ => MarginMode::StrictIsolated,
                    },
                };
                for named in [false, true] {
                    let mut expected = vec![if named { 0x85 } else { 0x95 }];
                    for key in [
                        "coin",
                        "szDecimals",
                        "oraclePx",
                        "marginTableId",
                        "marginMode",
                    ] {
                        if named {
                            string(&mut expected, key);
                        }
                        match key {
                            "coin" => string(&mut expected, &coin),
                            "szDecimals" => {
                                if sz >= 128 {
                                    expected.push(0xcc)
                                }
                                expected.push(sz);
                            }
                            "oraclePx" => string(&mut expected, "0.50"),
                            "marginTableId" => match id {
                                0..=127 => expected.push(id as u8),
                                255 => expected.extend([0xcc, 255]),
                                256 => expected.extend([0xcd, 1, 0]),
                                _ => expected.extend([0xce, 255, 255, 255, 255]),
                            },
                            _ => string(&mut expected, mode_name),
                        }
                    }
                    let actual = if named {
                        rmp_serde::to_vec_named(&row)
                    } else {
                        rmp_serde::to_vec(&row)
                    }
                    .unwrap();
                    assert_eq!(expected, actual);
                    expected[0] ^= 1;
                    assert_ne!(expected, actual);
                }
            }
        }
    }
}
