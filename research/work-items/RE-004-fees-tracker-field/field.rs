//! RE-004 #3913. MessagePack field writer for the FeeTracker inside exchange state.
#![forbid(unsafe_code)]
extern crate trading_state_encoders as t;
use serde::Serialize;
use std::collections::BTreeSet;
use t::trackers::{FeeTiers, StakeDiscountTiers};
use t::{book, exch, L1Map, Ntl, Ntli, Token, User, Wei};
#[derive(Serialize, Clone, Copy)]
struct FeeRateMapSerde((f64, f64, f64, f64));
#[derive(Serialize, Clone, Copy)]
#[serde(into = "FeeRateMapSerde")]
struct Rates([f64; 4]);
impl From<Rates> for FeeRateMapSerde {
    fn from(r: Rates) -> Self {
        let [a, b, c, d] = r.0;
        FeeRateMapSerde((a, b, c, d))
    }
}
#[derive(Serialize)]
struct FeeSchedule {
    rates: Rates,
    tiers: FeeTiers,
    referral_discount: f64,
    referrer_keep: f64,
    destination: Address,
    extra_destination_fractions: L1Map<User, f64>,
    stake_discount_tiers: StakeDiscountTiers,
    weigh_spot_volume_double: bool,
}
#[derive(Serialize)]
struct FeeTracker {
    fee_schedule: FeeSchedule,
    unrewarded_users: BTreeSet<User>,
    user_states: Users,
    referrer_states: Pairs<User, exch::ReferrerState>,
    code_to_referrer: Pairs<String, User>,
    referral_bucket_millis: u64,
    total_fees_collected: Ntli,
    total_spot_fees_collected: Ntl,
    collected_builder_fees: L1Map<User, L1Map<Token, Wei>>,
    trials_disabled: bool,
}

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Out<'a, 'b> =
    rmp_serde::encode::Compound<'a, &'b mut Vec<u8>, rmp_serde::config::DefaultConfig>;
#[inline(never)]
fn encode(mut c: Out, f: &FeeTracker) -> Result<(), rmp_serde::encode::Error> {
    serde::ser::SerializeStruct::serialize_field(&mut c, "ftr", f)
}
struct Users(exch::SeqMap<User, book::FeeUserState>);
impl Serialize for Users {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(&self.0 .0)
    }
}
#[derive(Serialize)]
struct Address(t::H160);
#[derive(Serialize)]
struct Alias(t::H160);
#[derive(Serialize)]
struct Totals {
    another_total: Ntli,
    taken: Ntl,
    secondary_total_millis: u64,
    account: Alias,
}
fn drive(c: Out, f: &FeeTracker) -> Result<(), rmp_serde::encode::Error> {
    encode(c, f)
}
use serde::ser::SerializeStruct;
// Auxiliary serializer uses only. Vary keys for both amount types and keep the
// timestamp keys equal in length to probe argument specialization. These are
// compiler inputs, never inferred node data.
fn totals(mut c: Out, t: &Totals) -> Result<(), rmp_serde::encode::Error> {
    c.serialize_field("another_total", &t.another_total)?;
    c.serialize_field("taken", &t.taken)?;
    c.serialize_field("secondary_total_millis", &t.secondary_total_millis)?;
    c.serialize_field("account", &t.account)?;
    c.serialize_field("changes_1", &t.another_total)?;
    c.serialize_field("volume_1", &t.taken)?;
    c.serialize_field("secondary_00001_millis", &t.secondary_total_millis)?;
    c.serialize_field("changes_2", &t.another_total)?;
    c.serialize_field("volume_2", &t.taken)?;
    c.serialize_field("secondary_00002_millis", &t.secondary_total_millis)?;
    c.serialize_field("changes_3", &t.another_total)?;
    c.serialize_field("volume_3", &t.taken)?;
    c.serialize_field("secondary_00003_millis", &t.secondary_total_millis)?;
    c.serialize_field("changes_4", &t.another_total)?;
    c.serialize_field("volume_4", &t.taken)?;
    c.serialize_field("secondary_00004_millis", &t.secondary_total_millis)?;
    c.serialize_field("changes_5", &t.another_total)?;
    c.serialize_field("volume_5", &t.taken)?;
    c.serialize_field("secondary_00005_millis", &t.secondary_total_millis)?;
    Ok(())
}
fn main() {
    std::hint::black_box(drive as fn(Out, &FeeTracker) -> _);
    std::hint::black_box(totals as fn(Out, &Totals) -> _);
}
struct Pairs<K, V>(L1Map<K, V>);
impl<K: Serialize, V: Serialize> Serialize for Pairs<K, V> {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.iter())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    fn empty() -> FeeTracker {
        FeeTracker {
            fee_schedule: FeeSchedule {
                rates: Rates([0.25, -0.0, 1.0, -2.0]),
                tiers: FeeTiers {
                    vip: vec![],
                    mm: vec![],
                },
                referral_discount: 0.0,
                referrer_keep: 0.0,
                destination: Address(t::H160([0; 20])),
                extra_destination_fractions: L1Map::default(),
                stake_discount_tiers: StakeDiscountTiers { tiers: vec![] },
                weigh_spot_volume_double: false,
            },
            unrewarded_users: BTreeSet::new(),
            user_states: Users(exch::SeqMap::default()),
            referrer_states: Pairs(L1Map::default()),
            code_to_referrer: Pairs(L1Map::default()),
            referral_bucket_millis: 0,
            total_fees_collected: Ntli::default(),
            total_spot_fees_collected: Ntl::default(),
            collected_builder_fees: L1Map::default(),
            trials_disabled: false,
        }
    }

    #[test]
    fn field_offsets() {
        assert_eq!(size_of::<FeeSchedule>(), 0xb0);
        assert_eq!(
            [
                offset_of!(FeeSchedule, tiers),
                offset_of!(FeeSchedule, stake_discount_tiers),
                offset_of!(FeeSchedule, extra_destination_fractions),
                offset_of!(FeeSchedule, rates),
                offset_of!(FeeSchedule, referral_discount),
                offset_of!(FeeSchedule, referrer_keep),
                offset_of!(FeeSchedule, destination),
                offset_of!(FeeSchedule, weigh_spot_volume_double)
            ],
            [0, 0x30, 0x48, 0x68, 0x88, 0x90, 0x98, 0xac]
        );
        assert_eq!(
            [
                offset_of!(FeeTracker, fee_schedule),
                offset_of!(FeeTracker, user_states),
                offset_of!(FeeTracker, referrer_states),
                offset_of!(FeeTracker, code_to_referrer),
                offset_of!(FeeTracker, collected_builder_fees),
                offset_of!(FeeTracker, unrewarded_users),
                offset_of!(FeeTracker, referral_bucket_millis),
                offset_of!(FeeTracker, total_fees_collected),
                offset_of!(FeeTracker, total_spot_fees_collected),
                offset_of!(FeeTracker, trials_disabled)
            ],
            [0, 0xb0, 0xf8, 0x118, 0x138, 0x158, 0x170, 0x178, 0x180, 0x188]
        );
    }

    #[test]
    fn default_fields_present() {
        let mut value = empty();
        let named = rmp_serde::to_vec_named(&value).unwrap();
        assert!(named.starts_with(b"\x8a\xacfee_schedule\x88\xa5rates\x94"));
        assert!(named.ends_with(b"\xb4total_fees_collected\x00\xb9total_spot_fees_collected\x00\xb6collected_builder_fees\x90\xaftrials_disabled\xc2"));
        value.trials_disabled = true;
        let enabled = rmp_serde::to_vec_named(&value).unwrap();
        assert_eq!(named[..named.len() - 1], enabled[..enabled.len() - 1]);
        assert_eq!(enabled.last(), Some(&0xc3));
    }

    #[test]
    fn nested_array() {
        use serde::Serializer;
        let mut bytes = vec![];
        let mut serializer = rmp_serde::Serializer::new(&mut bytes);
        encode(serializer.serialize_struct("State", 1).unwrap(), &empty()).unwrap();
        assert_eq!(&bytes[..4], &[0x91, 0x9a, 0x98, 0x94]);
        for (i, rate) in [0.25f64, -0.0, 1.0, -2.0].into_iter().enumerate() {
            let start = 4 + 9 * i;
            assert_eq!(bytes[start], 0xcb);
            assert_eq!(bytes[start + 1..start + 9], rate.to_be_bytes());
        }
        assert_eq!(bytes[40], 0x92);
        assert!(bytes.ends_with(&[0, 0, 0, 0x90, 0xc2]));
    }
}
