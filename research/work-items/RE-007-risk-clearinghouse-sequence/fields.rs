#[derive(Deserialize)]
struct PerpMeta {
    universe: Vec<[u64; 4]>,
    name: String,
    tables: Map<Vec<[u64; 3]>>,
    pdi: usize,
    token: usize,
}
#[derive(Deserialize)]
struct UserStates {
    user: Vec<[u64; 8]>,
    index: [u64; 6],
    positions: std::collections::BTreeSet<[u8; 20]>,
    orders: Vec<[u64; 4]>,
    other: [u64; 6],
    oi: Map<i64>,
    ar: Map<u64>,
}
#[derive(Deserialize)]
enum MainOrHip3 {
    Main(Map<i64>, Map<u64>),
    Hip3(Vec<u64>, Map<i64>, [u64; 31]),
}
#[derive(Deserialize)]
struct Ntli(i64);
#[derive(Deserialize, Default)]
struct Ntl(u64);
#[derive(Deserialize)]
struct UsdcNtl(u64);
#[derive(Deserialize)]
struct MaxLeverage(std::num::NonZeroU8);
impl Default for Time {
    fn default() -> Self {
        Time(std::num::NonZeroU32::new(0xf6401a).unwrap(), 0, 0)
    }
}
#[derive(Deserialize)]
struct UsdcNtlScaleSerde(f64, u64);
#[derive(Deserialize)]
#[serde(from = "UsdcNtlScaleSerde")]
struct Rate(f64);
impl From<UsdcNtlScaleSerde> for Rate {
    fn from(x: UsdcNtlScaleSerde) -> Self {
        Self(x.0)
    }
}
#[derive(Deserialize)]
pub struct Clearinghouse {
    meta: PerpMeta,
    user_states: UserStates,
    oracle: Oracle,
    total_net_deposit: Ntli,
    total_non_bridge_deposit: Ntl,
    perform_auto_deleveraging: bool,
    adl_shortfall_remaining: Ntl,
    bridge2_withdraw_fee: UsdcNtl,
    #[serde(default)]
    daily_exchange_scaled_and_raw_vlms: Map<[u64; 2], u32>,
    halted_assets: std::collections::BTreeSet<u64>,
    override_max_signed_distances_from_oracle: Map<f64>,
    max_withdraw_leverage: MaxLeverage,
    last_set_global_time: Time,
    #[serde(default)]
    lnsgt: Time,
    usdc_ntl_scale: Rate,
    isolated_external: Map<f64>,
    isolated_oracle: Map<f64>,
    moh: MainOrHip3,
    #[serde(default)]
    znfn: Ntl,
}

pub type Bytes<'a> = SeqDeserializer<std::iter::Copied<std::slice::Iter<'a, u8>>, Error>;
#[no_mangle]
pub fn read(bytes: &[u8]) -> Result<Clearinghouse, Error> {
    rmp_serde::from_slice::<Clearinghouse>(bytes)
}
// Retain standalone implementations for shared iterator and length calls.
fn main() {
    #[cfg(more_iters)]
    std::hint::black_box(
        <std::collections::btree_map::IntoIter<u32, [u64; 2]> as Iterator>::next as *const (),
    );
    #[cfg(not(more_iters))]
    std::hint::black_box(
        <std::collections::btree_map::IntoIter<u64, f64> as Iterator>::next as *const (),
    );
    std::hint::black_box(
        <std::collections::btree_set::IntoIter<u64> as Iterator>::next as *const (),
    );

    #[cfg(more_iters)]
    {
        std::hint::black_box(
            <std::collections::btree_map::IntoIter<ReferenceOracleKey, Row> as Iterator>::next
                as *const (),
        );
        std::hint::black_box(<std::collections::btree_map::IntoIter<ReferenceOracleKey, ErrDurGuard> as Iterator>::next as *const ());
        std::hint::black_box(
            <std::collections::btree_map::IntoIter<u64, PxEmaTracker> as Iterator>::next
                as *const (),
        );
        std::hint::black_box(
            <std::collections::btree_map::IntoIter<u64, usize> as Iterator>::next as *const (),
        );
        std::hint::black_box(
            <std::collections::btree_map::IntoIter<u64, Ema> as Iterator>::next as *const (),
        );
    }
    std::hint::black_box(
        <std::collections::btree_map::IntoIter<u64, u64> as Iterator>::next as *const (),
    );
    std::hint::black_box(
        <std::collections::btree_map::IntoIter<[u8; 20], [u64; 3]> as Iterator>::next as *const (),
    );
    std::hint::black_box(
        <std::collections::btree_map::IntoIter<ReferenceOracleKey, ReferenceOracleConfigChange> as Iterator>::next as *const (),
    );
    std::hint::black_box(
        <std::collections::btree_map::IntoIter<u64, [u64; 3]> as Iterator>::next as *const (),
    );
    std::hint::black_box(read as fn(_) -> _);
    std::hint::black_box(
        <Error as serde::de::Error>::invalid_length as fn(usize, &dyn serde::de::Expected) -> Error,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};
    #[test]
    fn element_offsets() {
        assert_eq!(size_of::<Clearinghouse>(), 0x510);
        let offsets = [
            offset_of!(Clearinghouse, meta),
            offset_of!(Clearinghouse, user_states),
            offset_of!(Clearinghouse, oracle),
            offset_of!(Clearinghouse, total_net_deposit),
            offset_of!(Clearinghouse, total_non_bridge_deposit),
            offset_of!(Clearinghouse, perform_auto_deleveraging),
            offset_of!(Clearinghouse, adl_shortfall_remaining),
            offset_of!(Clearinghouse, bridge2_withdraw_fee),
            offset_of!(Clearinghouse, daily_exchange_scaled_and_raw_vlms),
            offset_of!(Clearinghouse, halted_assets),
            offset_of!(Clearinghouse, override_max_signed_distances_from_oracle),
            offset_of!(Clearinghouse, max_withdraw_leverage),
            offset_of!(Clearinghouse, last_set_global_time),
            offset_of!(Clearinghouse, lnsgt),
            offset_of!(Clearinghouse, usdc_ntl_scale),
            offset_of!(Clearinghouse, isolated_external),
            offset_of!(Clearinghouse, isolated_oracle),
            offset_of!(Clearinghouse, moh),
            offset_of!(Clearinghouse, znfn),
        ];
        assert_eq!(
            offsets,
            [
                0, 0x60, 0x148, 0x4a8, 0x4b0, 0x508, 0x4b8, 0x4c0, 0x2f8, 0x4c8, 0x318, 0x509,
                0x4f0, 0x4fc, 0x4e0, 0x338, 0x358, 0x378, 0x4e8
            ]
        );
        assert_eq!(Time::default().0.get(), 0xf6401a);
    }
    #[test]
    fn short_binary() {
        for wire in [&[0xc4, 0][..], &[0xc5, 0, 0], &[0xc6, 0, 0, 0, 0]] {
            assert_eq!(
                read(wire).err().unwrap().to_string(),
                "invalid length 0, expected struct Clearinghouse with 19 elements"
            );
        }
        assert!(matches!(
            read(&[0xc4, 2, 12]),
            Err(Error::InvalidDataRead(_))
        ));
    }
    #[test]
    fn first_field() {
        for i in 0..=255 {
            let want = format!("invalid type: integer `{i}`, expected struct PerpMeta");
            for wire in [&[0xc4, 1, i][..], &[0xc4, 3, i, 0, 255]] {
                assert_eq!(read(wire).err().unwrap().to_string(), want);
            }
        }
    }
}
