//! Locus 3 and 8 of the named #115 checkpoint. The keys below follow
//! 0x56795d0 and 0x5674790. In particular, reserve fields are u/p/t and
//! each pool user's counter precedes the token table.
//! See RE-009-node115-abci-fees-checkpoint for both writer replays.
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use node115_checkpoint_clock_text::{
    render_checkpoint_clock,
    time_producer::{Date, DateTime, from_clock_read},
};

use super::super::state_guards::{BucketGuard, GuardError, read_nonzero};
use super::super::state_maps::UserMap;
use super::super::state_records::{User, Value, refuse_byte};
use super::super::state_scalars::{Cursor, ScalarError};
use super::super::state_times::{TimeError, parse_time};
use super::super::state_trackers::{Float, Px, Seconds};
use super::super::state_vaults::Ntli;
use super::exchange::{Keys, SeqMap, named_record};
use super::locus::text;
use super::wire::{self, Encode, Writer};

/// A signed checkpoint integer. Positive values use the same shortest
/// representation as unsigned amounts, even above i32::MAX.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignedAmount(pub i64);

impl Value for SignedAmount {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        Ok(Self(Ntli::read(c, byte)?.0))
    }
}

impl Encode for SignedAmount {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        let (marker, width) = match self.0 {
            0.. => return (self.0 as u64).encode(w),
            -32.. => (self.0 as u8, 0),
            -128.. => (0xd0, 1),
            -32768.. => (0xd1, 2),
            -2147483648.. => (0xd2, 4),
            _ => (0xd3, 8),
        };
        w.0.push(marker);
        w.0.extend_from_slice(&self.0.to_be_bytes()[8 - width..]);
        Ok(())
    }
}

fn epoch() -> DateTime {
    from_clock_read(0, 0).expect("the Unix epoch is in the calendar")
}

/// A calendar day on its own, as used by fee trials and fee user rows.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FeeDate(pub Date);

impl Value for FeeDate {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        let day = text(c)?;
        // The signed six-digit years are the widest supported dates.
        if day.len() > 13 {
            return Err(ScalarError::InvalidLength(day.len() as u64).into());
        }
        let t = parse_time(&format!("{day}T00:00:00")).map_err(TimeError::Parse)?;
        Ok(Self(t.date))
    }
}

impl Encode for FeeDate {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        let t = render_checkpoint_clock(self.0.packed as u32, 0, 0).ok_or(())?;
        if parse_time(t.as_str()).map_err(|_| ())?.date != self.0 {
            return Err(());
        }
        w.text(t.as_str().strip_suffix("T00:00:00").ok_or(())?)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FeeRates(pub [Float; 4]);

impl Value for FeeRates {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        let marker = c.take(1)?[0];
        if marker != 0x94 {
            return Err(ScalarError::Marker(marker).into());
        }
        let mut rates = [Float(0); 4];
        for rate in &mut rates {
            *rate = Float::read(c, None)?;
        }
        Ok(Self(rates))
    }
}

impl Encode for FeeRates {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        self.0.encode(w)
    }
}

// Both signs of zero are omitted at 0x549a430 and 0x54981f0. A retained
// four-rate array still preserves the exact bits of all four entries.
fn nonzero(x: &Float) -> bool {
    f64::from_bits(x.0) != 0.0
}

impl FeeRates {
    const ZERO: Self = Self([Float(0); 4]);

    fn sparse(&self) -> Option<&dyn Encode> {
        self.0.iter().any(nonzero).then_some(self)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FeeTrial {
    pub b: FeeRates,
    pub n: FeeRates,
    pub e: FeeDate,
}

impl Value for FeeTrial {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        let mut keys = Keys::start(c)?;
        let b = keys.take(c, "b")?.unwrap_or(FeeRates::ZERO);
        let n = keys.take(c, "n")?.unwrap_or(FeeRates::ZERO);
        let e = keys.take(c, "e")?.ok_or(GuardError::MissingField("e"))?;
        if keys.left != 0 {
            return Err(GuardError::UnknownVariant);
        }
        Ok(Self { b, n, e })
    }
}

impl Encode for FeeTrial {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        w.sparse([
            ("b", self.b.sparse()),
            ("n", self.n.sparse()),
            ("e", Some(&self.e)),
        ])
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UserFee {
    pub r: FeeRates,
    pub b: Float,
    pub t: Option<FeeTrial>,
    pub s: Float,
}

impl Value for UserFee {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        let mut keys = Keys::start(c)?;
        let r = keys.take(c, "r")?.unwrap_or(FeeRates::ZERO);
        let b = keys.take(c, "b")?.unwrap_or(Float(0));
        let t = keys.take(c, "t")?;
        let s = keys.take(c, "s")?.unwrap_or(Float(0));
        if keys.left != 0 {
            return Err(GuardError::UnknownVariant);
        }
        Ok(Self { r, b, t, s })
    }
}

impl Encode for UserFee {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        w.sparse([
            ("r", self.r.sparse()),
            ("b", nonzero(&self.b).then_some(&self.b)),
            ("t", self.t.as_ref().map(|trial| trial as &dyn Encode)),
            ("s", nonzero(&self.s).then_some(&self.s)),
        ])
    }
}

named_record!(VipTier {
    ntl_cutoff: u64 = "ntl_cutoff",
    rates: FeeRates = "rates",
    staking_keep_frac_for_referrer: Float = "staking_keep_frac_for_referrer",
});

named_record!(MakerTier {
    maker_fraction_cutoff: Float = "maker_fraction_cutoff",
    add: Float = "add",
});

named_record!(FeeTiers {
    vip: Vec<VipTier> = "vip",
    mm: Vec<MakerTier> = "mm",
});

named_record!(StakeDiscount {
    boms: Float = "boms",
    discount: Float = "discount",
});

named_record!(StakeDiscountTiers {
    tiers: Vec<StakeDiscount> = "tiers",
});

named_record!(FeeSchedule {
    rates: FeeRates = "rates",
    tiers: FeeTiers = "tiers",
    referral_discount: Float = "referral_discount",
    referrer_keep: Float = "referrer_keep",
    destination: User = "destination",
    extra_destination_fractions: UserMap<Float> = "extra_destination_fractions",
    stake_discount_tiers: StakeDiscountTiers = "stake_discount_tiers",
    weigh_spot_volume_double: bool = "weigh_spot_volume_double",
});

named_record!(FeeToken {
    v: u64 = "V" or 0,
    u: u64 = "U" or 0,
    c: u64 = "C" or 0,
    r: u64 = "r" or 0,
    f: u64 = "F" or 0,
    t: u64 = "T" or 0,
});

named_record!(FeeUser {
    r: Option<User> = "r" or None,
    fee: Option<UserFee> = "F" or None,
    m: UserMap<u64> = "m" or UserMap::new(),
    l: Option<FeeDate> = "l" or None,
    tokens: BTreeMap<u64, FeeToken> = "T" or BTreeMap::new(),
});

named_record!(Referral {
    t: DateTime = "t" or epoch(),
});

named_record!(Referrer {
    code: String = "c" or String::new(),
    n: u64 = "n" or 0,
    referrals: UserMap<Referral> = "s" or UserMap::new(),
    b: u64 = "b" or 0,
    n_per_bucket: u64 = "n_per_bucket" or 0,
});

named_record!(FeeTracker {
    fee_schedule: FeeSchedule = "fee_schedule",
    unrewarded_users: BTreeSet<User> = "unrewarded_users",
    user_states: SeqMap<FeeUser> = "user_states",
    referrer_states: UserMap<Referrer> = "referrer_states",
    code_to_referrer: BTreeMap<String, User> = "code_to_referrer",
    referral_bucket_millis: u64 = "referral_bucket_millis",
    total_fees_collected: SignedAmount = "total_fees_collected",
    total_spot_fees_collected: u64 = "total_spot_fees_collected",
    collected_builder_fees: UserMap<BTreeMap<u64, u64>> = "collected_builder_fees",
    trials_disabled: bool = "trials_disabled",
});

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Positive(pub NonZeroU64);

impl Value for Positive {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        read_nonzero(c, byte).map(Self)
    }
}

impl Encode for Positive {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        self.0.encode(w)
    }
}

named_record!(ReserveLeg {
    t: u64 = "t" or 0,
    m: u64 = "m" or 0,
    u: u64 = "u" or 0,
    i: u64 = "i",
});

named_record!(RateCurve {
    i: u64 = "i" or 0,
    a: u64 = "a" or 0,
    k: u64 = "k" or 0,
    u: u64 = "u" or 0,
});

named_record!(Reserve {
    time: DateTime = "T" or epoch(),
    t: u64 = "t" or 0,
    p: u64 = "P" or 0,
    pc: u64 = "pc" or 0,
    upper_m: Option<Positive> = "M" or None,
    m: Option<Positive> = "m" or None,
    legs: (ReserveLeg, ReserveLeg) = "l",
    curve: RateCurve = "y",
    o: Px = "o",
    v: Option<u64> = "v",
});

named_record!(Reserves {
    u: bool = "u" or false,
    p: u64 = "p",
    t: BTreeMap<u64, Reserve> = "t",
});

named_record!(BackstopToken {
    p: Option<Px> = "p" or None,
    upper_p: Option<Px> = "P" or None,
    c: Option<u64> = "c" or None,
});

named_record!(Backstop {
    e: Option<Seconds> = "e" or None,
    er: SeqMap<BackstopToken, u64> = "er" or SeqMap(Vec::new()),
});

named_record!(BucketLimits {
    n: u64 = "n" or 0,
    m: Positive = "m",
});

named_record!(BucketCounter {
    n: u64 = "n" or 0,
    t: DateTime = "t" or epoch(),
});

named_record!(UserLeg {
    b: u64 = "b" or 0,
    s: u64 = "s" or 0,
});

named_record!(BoleUser {
    o: BucketCounter = "o" or BucketCounter { n: 0, t: epoch() },
    t: BTreeMap<u64, (UserLeg, UserLeg)> = "t",
});

named_record!(BolePool {
    dp: bool = "dp",
    du: bool = "du",
    o: bool = "o",
    os: bool = "os",
    pmmt: u64 = "pmmt",
    pmmu: u64 = "pmmu",
    e: bool = "e",
    pmv: u64 = "pmv",
    pma: SignedAmount = "pma",
    r: Reserves = "r",
    p: Float = "p",
    n: Float = "n",
    b: Backstop = "b",
    bog: BucketGuard = "bog",
    pmdl: BucketLimits = "pmdl",
    pml: BucketLimits = "pml",
    uobc: BucketCounter = "uobc",
    ubgl: BucketLimits = "ubgl",
    ubul: BucketLimits = "ubul",
    bwo: bool = "bwo",
    mbs: u64 = "mbs",
    u: UserMap<BoleUser> = "u",
});

#[cfg(test)]
mod tests {
    use super::*;

    macro_rules! fixture {
        ($file:literal) => {
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../research/work-items/RE-009-node115-abci-fees-checkpoint/",
                $file
            ))
        };
    }
    const FEES: &[u8] = fixture!("populated-locus-3.rmp");
    const OTHER_FEES: &[u8] = fixture!("alternate-locus-3.rmp");
    const POOL: &[u8] = fixture!("populated-locus-8.rmp");
    const OTHER_POOL: &[u8] = fixture!("alternate-locus-8.rmp");

    fn read<T: Value>(bytes: &[u8]) -> Option<T> {
        let mut c = Cursor { bytes, at: 0 };
        let value = T::read(&mut c, None).ok()?;
        (c.at == bytes.len()).then_some(value)
    }

    fn encode<T: Encode>(value: &T) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        value.encode(&mut Writer(&mut out)).ok()?;
        Some(out)
    }

    fn inspect<T: Value + Encode>(data: &[u8]) -> T {
        let value = read::<T>(data).unwrap();
        assert_eq!(encode(&value).unwrap(), data);
        assert!(read::<T>(&[0xc3]).is_none());
        assert!(read::<T>(&[data, &[0xc0]].concat()).is_none());
        for n in 0..data.len() {
            assert!(read::<T>(&data[..n]).is_none(), "truncation {n}");
        }
        value
    }

    #[test]
    fn fee_schedule_and_sparse_rows_from_both_named_writers() {
        let tracker = inspect::<FeeTracker>(FEES);
        assert_eq!(tracker.total_fees_collected.0, i64::MIN);
        assert_eq!(tracker.total_spot_fees_collected, u64::MAX);
        assert_eq!(tracker.fee_schedule.rates.0[0], Float((-0.0_f64).to_bits()));
        assert_eq!(
            tracker.fee_schedule.rates.0[3],
            Float(0x7ff8_0000_0000_0123)
        );
        assert_eq!(tracker.fee_schedule.tiers.vip[0].ntl_cutoff, u64::MAX);
        assert_eq!(tracker.code_to_referrer["CODE"], User([6; 20]));
        assert_eq!(tracker.referrer_states[&User([6; 20])].n_per_bucket, 13);
        let rows = &tracker.user_states.0;
        assert_eq!((rows[0].0, rows[1].0), (User([7; 20]), User([4; 20])));
        assert_eq!(rows[0].1.tokens[&1].r, 8);
        assert_eq!(rows[0].1.l.unwrap().0.year, 10000);
        let trial = rows[0].1.fee.as_ref().unwrap().t.as_ref().unwrap();
        assert_eq!(trial.e.0.ordinal, 60);
        let other = inspect::<FeeTracker>(OTHER_FEES);
        let fee = other.user_states.0[0].1.fee.as_ref().unwrap();
        assert_eq!(fee.t.as_ref().unwrap().e.0.year, -1);
        assert_eq!(fee.r, FeeRates::ZERO);
        assert_eq!(fee.b, Float(0));
        assert_eq!(fee.s, Float(0));
    }

    #[test]
    fn bole_reserve_backstop_and_user_rows_from_both_named_writers() {
        let pool = inspect::<BolePool>(POOL);
        assert!(pool.r.u);
        assert_eq!(pool.r.p, 2);
        let reserve = &pool.r.t[&2];
        assert_eq!(reserve.legs.1.i, 8);
        assert_eq!(reserve.curve.u, 12);
        assert_eq!(reserve.v, Some(0));
        assert_eq!(pool.pma.0, -129);
        assert_eq!((pool.b.er.0[0].0, pool.b.er.0[1].0), (9, 2));
        assert_eq!(pool.b.er.0[1].1.c, Some(0));
        let user = &pool.u[&User([4; 20])];
        assert_eq!(user.o.n, 3);
        assert_eq!(user.t[&2].1.s, 11);
        let other = inspect::<BolePool>(OTHER_POOL);
        assert_eq!(other.uobc.t, epoch());
        assert_eq!(other.b.e, None);
        assert!(other.b.er.0.is_empty());
        assert_eq!(other.r.t[&1].v, None);
        assert_eq!(other.r.t[&1].time, epoch());
    }

    fn hex(s: &str) -> Vec<u8> {
        assert_eq!(s.len() % 2, 0);
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn target_mutations_reject_normalize_or_reemit() {
        let controls = std::str::from_utf8(fixture!("controls.tsv")).unwrap();
        let mut counts = [0; 3];
        for row in controls.lines().skip(1) {
            let f: Vec<_> = row.split('\t').collect();
            let base = match f[0] {
                "3" => FEES,
                "8" => POOL,
                _ => panic!("{row}"),
            };
            let offset = f[2].parse::<usize>().unwrap();
            let before = hex(f[3]);
            let range = offset..offset + before.len();
            assert_eq!(&base[range.clone()], before);
            let mut data = base.to_vec();
            data.splice(range, hex(f[4]));
            let out = if f[0] == "3" {
                read::<FeeTracker>(&data).map(|v| encode(&v).unwrap())
            } else {
                read::<BolePool>(&data).map(|v| encode(&v).unwrap())
            };
            match f[5] {
                "refuse" => {
                    assert!(out.is_none(), "{row}");
                    counts[0] += 1;
                }
                "normalize" => {
                    // A reordered record already fails the stricter key scan.
                    if f[1] == "reorder" {
                        assert!(out.is_none());
                    } else {
                        assert_eq!(out.as_deref(), Some(base), "{row}");
                        assert_ne!(base, data);
                    }
                    counts[1] += 1;
                }
                "same" => {
                    assert_eq!(out, Some(data), "{row}");
                    counts[2] += 1;
                }
                _ => panic!("{row}"),
            }
        }
        assert_eq!(counts, [19, 3, 9]);
    }

    #[test]
    fn writer_uses_values_and_refuses_invalid_edits() {
        let mut tracker = read::<FeeTracker>(OTHER_FEES).unwrap();
        let neg_zero = Float((-0.0_f64).to_bits());
        let fee = tracker.user_states.0[0].1.fee.as_mut().unwrap();
        fee.r.0[0] = neg_zero;
        fee.b = neg_zero;
        fee.s = neg_zero;
        assert_eq!(encode(&tracker).unwrap(), OTHER_FEES);
        let fee = tracker.user_states.0[0].1.fee.as_mut().unwrap();
        fee.r.0[3] = Float(1);
        let updated = encode(&tracker).unwrap();
        assert_ne!(updated, OTHER_FEES);
        let next = read::<FeeTracker>(&updated).unwrap();
        assert_eq!(
            next.user_states.0[0].1.fee.as_ref().unwrap().r.0[0],
            neg_zero
        );
        let fee = tracker.user_states.0[0].1.fee.as_mut().unwrap();
        fee.t.as_mut().unwrap().e.0.ordinal = 0;
        assert!(encode(&tracker).is_none());
        let mut pool = read::<BolePool>(POOL).unwrap();
        pool.b.er.0[1].0 = pool.b.er.0[0].0;
        assert!(encode(&pool).is_none());
        let mut pool = read::<BolePool>(OTHER_POOL).unwrap();
        pool.b.e = Some(Seconds(f64::NEG_INFINITY.to_bits()));
        assert!(encode(&pool).is_none());
    }
}
