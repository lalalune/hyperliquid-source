//! The `userFees` reply (request 20), as the #115 writer `0x2ed6f70` makes it.
//!
//! The reply is the dataful variant of the reply enum: a first word below 2 (the
//! trial tag) selects arm 21 of `0x2f00c30`, which serializes 0x120 bytes through
//! the constructor `0x2ef9110`. Every field below is written, in this order, also
//! when it is empty: `trial`, `nextTrialAvailableTimestamp` and `stakingLink` are
//! `null` then. Evidence: `research/work-items/RE-012-i11361-user-fees-reply`.
//!
//! `hl-node` does not answer `userFees` yet: the rows of `dailyUserVlm` come from
//! `0x237c590` and `0x2c81080`, which read volume of sub-accounts and of every DEX,
//! and the rates from the call through slot `0x64e6a50`; neither is interpreted.

use std::fmt::Write as _;

use crate::spot_state::decimal;

/// A row of `dailyUserVlm` (0x20 bytes, writer `0x2ed7620`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DailyVolume {
    /// Days since 1970-01-01; #115 keeps a chrono `NaiveDate` at +0x18.
    pub day: i32,
    pub user_cross: f64,
    pub user_add: f64,
    pub exchange: f64,
}

/// A row of `tiers.vip` (0x28 bytes, writer `0x2ed6b50`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct VipTier {
    pub ntl_cutoff: f64,
    pub cross: f64,
    pub add: f64,
    pub spot_cross: f64,
    pub spot_add: f64,
}

/// A row of `tiers.mm` (0x10 bytes, writer `0x2ed6a30`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MmTier {
    pub maker_fraction_cutoff: f64,
    pub add: f64,
}

/// A row of `stakingDiscountTiers`, and `activeStakingDiscount` (writer `0x2ed6910`).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct StakingDiscount {
    pub bps_of_max_supply: f64,
    pub discount: f64,
}

/// `feeSchedule` (0x70 bytes at +0x58, writer `0x2ed7210`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FeeSchedule {
    pub cross: f64,
    pub add: f64,
    pub spot_cross: f64,
    pub spot_add: f64,
    pub vip: Vec<VipTier>,
    pub mm: Vec<MmTier>,
    pub referral_discount: f64,
    pub staking_discount_tiers: Vec<StakingDiscount>,
}

/// `trial` (writer `0x2ed6df0`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FeeTrial {
    pub perp_cross_base_rate: f64,
    pub perp_add_base_rate: f64,
    pub spot_cross_base_rate: f64,
    pub spot_add_base_rate: f64,
    pub end_timestamp: u64,
}

/// `stakingLink` (tag byte at +0x108, address at +0x109; writer `0x2ed73c0`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StakingLink {
    /// Tag 0: `{"type":"requested","stakingUser":..}`.
    Requested { staking_user: [u8; 20] },
    /// Tag 1: `{"type":"tradingUser","stakingUser":..}`.
    TradingUser { staking_user: [u8; 20] },
    /// Tag 2: `{"type":"stakingUser","tradingUser":..}`.
    StakingUser { trading_user: [u8; 20] },
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct UserFees {
    pub daily_user_vlm: Vec<DailyVolume>,
    pub fee_schedule: FeeSchedule,
    pub user_cross_rate: f64,
    pub user_add_rate: f64,
    pub user_spot_cross_rate: f64,
    pub user_spot_add_rate: f64,
    pub active_referral_discount: f64,
    pub trial: Option<FeeTrial>,
    pub fee_trial_escrow: f64,
    pub next_trial_available_timestamp: Option<u64>,
    pub staking_link: Option<StakingLink>,
    pub active_staking_discount: StakingDiscount,
}

impl UserFees {
    /// The reply body. Each f64 goes through `0x2ebfd30` as a quoted decimal.
    pub fn json(&self) -> String {
        let mut out = String::from(r#"{"dailyUserVlm":["#);
        for (i, row) in self.daily_user_vlm.iter().enumerate() {
            if i != 0 {
                out.push(',');
            }
            let _ = write!(out, r#"{{"date":"{}","#, date(row.day));
            amounts(&mut out, &[("userCross", row.user_cross), ("userAdd", row.user_add), ("exchange", row.exchange)]);
            out.push('}');
        }
        let s = &self.fee_schedule;
        out.push_str(r#"],"feeSchedule":{"#);
        amounts(&mut out, &[("cross", s.cross), ("add", s.add), ("spotCross", s.spot_cross), ("spotAdd", s.spot_add)]);
        out.push_str(r#","tiers":{"vip":["#);
        for (i, t) in s.vip.iter().enumerate() {
            out.push_str(if i == 0 { "{" } else { ",{" });
            amounts(
                &mut out,
                &[
                    ("ntlCutoff", t.ntl_cutoff),
                    ("cross", t.cross),
                    ("add", t.add),
                    ("spotCross", t.spot_cross),
                    ("spotAdd", t.spot_add),
                ],
            );
            out.push('}');
        }
        out.push_str(r#"],"mm":["#);
        for (i, t) in s.mm.iter().enumerate() {
            out.push_str(if i == 0 { "{" } else { ",{" });
            amounts(&mut out, &[("makerFractionCutoff", t.maker_fraction_cutoff), ("add", t.add)]);
            out.push('}');
        }
        out.push_str("]},");
        amounts(&mut out, &[("referralDiscount", s.referral_discount)]);
        out.push_str(r#","stakingDiscountTiers":["#);
        for (i, t) in s.staking_discount_tiers.iter().enumerate() {
            if i != 0 {
                out.push(',');
            }
            staking_discount(&mut out, t);
        }
        out.push_str("]},");
        amounts(
            &mut out,
            &[
                ("userCrossRate", self.user_cross_rate),
                ("userAddRate", self.user_add_rate),
                ("userSpotCrossRate", self.user_spot_cross_rate),
                ("userSpotAddRate", self.user_spot_add_rate),
                ("activeReferralDiscount", self.active_referral_discount),
            ],
        );
        out.push_str(r#","trial":"#);
        match &self.trial {
            None => out.push_str("null"),
            Some(t) => {
                out.push('{');
                amounts(
                    &mut out,
                    &[
                        ("perpCrossBaseRate", t.perp_cross_base_rate),
                        ("perpAddBaseRate", t.perp_add_base_rate),
                        ("spotCrossBaseRate", t.spot_cross_base_rate),
                        ("spotAddBaseRate", t.spot_add_base_rate),
                    ],
                );
                let _ = write!(out, r#","endTimestamp":{}}}"#, t.end_timestamp);
            }
        }
        out.push(',');
        amounts(&mut out, &[("feeTrialEscrow", self.fee_trial_escrow)]);
        out.push_str(r#","nextTrialAvailableTimestamp":"#);
        match self.next_trial_available_timestamp {
            None => out.push_str("null"),
            Some(ms) => {
                let _ = write!(out, "{ms}");
            }
        }
        out.push_str(r#","stakingLink":"#);
        match &self.staking_link {
            None => out.push_str("null"),
            Some(StakingLink::Requested { staking_user }) => link(&mut out, "requested", "stakingUser", staking_user),
            Some(StakingLink::TradingUser { staking_user }) => link(&mut out, "tradingUser", "stakingUser", staking_user),
            Some(StakingLink::StakingUser { trading_user }) => link(&mut out, "stakingUser", "tradingUser", trading_user),
        }
        out.push_str(r#","activeStakingDiscount":"#);
        staking_discount(&mut out, &self.active_staking_discount);
        out.push('}');
        out
    }
}

/// `"key":"decimal"` pairs joined by commas.
fn amounts(out: &mut String, fields: &[(&str, f64)]) {
    for (i, (key, value)) in fields.iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        let _ = write!(out, r#""{key}":"{}""#, decimal(*value));
    }
}

fn staking_discount(out: &mut String, t: &StakingDiscount) {
    out.push('{');
    amounts(out, &[("bpsOfMaxSupply", t.bps_of_max_supply), ("discount", t.discount)]);
    out.push('}');
}

fn link(out: &mut String, kind: &str, key: &str, address: &[u8; 20]) {
    let _ = write!(out, r#"{{"type":"{kind}","{key}":"0x"#);
    for byte in address {
        let _ = write!(out, "{byte:02x}");
    }
    out.push_str("\"}");
}

/// chrono's `NaiveDate` text (`0x1628bc0`): four digits for years 0 to 9999, else
/// a sign and at least four digits.
fn date(day: i32) -> String {
    let (year, month, day) = civil(i64::from(day));
    if (0..=9999).contains(&year) {
        format!("{year:04}-{month:02}-{day:02}")
    } else {
        format!("{year:+05}-{month:02}-{day:02}")
    }
}

/// The proleptic Gregorian date of a day number since 1970-01-01.
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(month <= 2), month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A value of the `input` column of `replies.tsv`.
    #[derive(Debug)]
    enum V {
        None,
        F(f64),
        I(u64),
        Neg(i64),
        A([u8; 20]),
        L(Vec<V>),
    }

    fn parse(text: &str) -> V {
        fn one(s: &[u8], at: &mut usize) -> V {
            let start = *at;
            if s[*at] == b'[' {
                *at += 1;
                let mut items = Vec::new();
                while s[*at] != b']' {
                    items.push(one(s, at));
                    if s[*at] == b',' {
                        *at += 1;
                    }
                }
                *at += 1;
                return V::L(items);
            }
            while *at < s.len() && s[*at] != b',' && s[*at] != b']' {
                *at += 1;
            }
            let word = std::str::from_utf8(&s[start..*at]).unwrap();
            match word.as_bytes()[0] {
                b'-' if word == "-" => V::None,
                b'-' => V::Neg(word.parse().unwrap()),
                b'f' => V::F(f64::from_bits(u64::from_str_radix(&word[1..], 16).unwrap())),
                b'a' => {
                    let mut a = [0u8; 20];
                    for (i, b) in a.iter_mut().enumerate() {
                        *b = u8::from_str_radix(&word[1 + 2 * i..3 + 2 * i], 16).unwrap();
                    }
                    V::A(a)
                }
                _ => V::I(word.parse().unwrap()),
            }
        }
        let mut at = 0;
        one(text.as_bytes(), &mut at)
    }

    impl V {
        fn f(&self) -> f64 {
            match self {
                V::F(x) => *x,
                v => panic!("not f64: {v:?}"),
            }
        }
        fn u(&self) -> u64 {
            match self {
                V::I(x) => *x,
                v => panic!("not u64: {v:?}"),
            }
        }
        fn i(&self) -> i32 {
            match self {
                V::I(x) => i32::try_from(*x).unwrap(),
                V::Neg(x) => i32::try_from(*x).unwrap(),
                v => panic!("not i32: {v:?}"),
            }
        }
        fn l(&self) -> &[V] {
            match self {
                V::L(x) => x,
                v => panic!("not a list: {v:?}"),
            }
        }
        fn opt(&self) -> Option<&V> {
            match self {
                V::None => None,
                v => Some(v),
            }
        }
    }

    fn reply(input: &V) -> UserFees {
        let [daily, vip, mm, stake, schedule, user, trial, next, active, link] = input.l() else {
            panic!("ten fields")
        };
        let f = |v: &V| v.l().iter().map(V::f).collect::<Vec<_>>();
        let (s, u, a) = (f(schedule), f(user), f(active));
        UserFees {
            daily_user_vlm: daily
                .l()
                .iter()
                .map(|r| {
                    let r = r.l();
                    DailyVolume { day: r[0].i(), user_cross: r[1].f(), user_add: r[2].f(), exchange: r[3].f() }
                })
                .collect(),
            fee_schedule: FeeSchedule {
                cross: s[0],
                add: s[1],
                spot_cross: s[2],
                spot_add: s[3],
                referral_discount: s[4],
                vip: vip
                    .l()
                    .iter()
                    .map(|r| {
                        let r = f(r);
                        VipTier { ntl_cutoff: r[0], cross: r[1], add: r[2], spot_cross: r[3], spot_add: r[4] }
                    })
                    .collect(),
                mm: mm.l().iter().map(|r| f(r)).map(|r| MmTier { maker_fraction_cutoff: r[0], add: r[1] }).collect(),
                staking_discount_tiers: stake
                    .l()
                    .iter()
                    .map(|r| f(r))
                    .map(|r| StakingDiscount { bps_of_max_supply: r[0], discount: r[1] })
                    .collect(),
            },
            user_cross_rate: u[0],
            user_add_rate: u[1],
            user_spot_cross_rate: u[2],
            user_spot_add_rate: u[3],
            active_referral_discount: u[4],
            fee_trial_escrow: u[5],
            trial: trial.opt().map(|t| {
                let t = t.l();
                FeeTrial {
                    perp_cross_base_rate: t[0].f(),
                    perp_add_base_rate: t[1].f(),
                    spot_cross_base_rate: t[2].f(),
                    spot_add_base_rate: t[3].f(),
                    end_timestamp: t[4].u(),
                }
            }),
            next_trial_available_timestamp: next.opt().map(V::u),
            staking_link: link.opt().map(|l| {
                let (tag, V::A(address)) = (l.l()[0].u(), &l.l()[1]) else { panic!("link") };
                match tag {
                    0 => StakingLink::Requested { staking_user: *address },
                    1 => StakingLink::TradingUser { staking_user: *address },
                    2 => StakingLink::StakingUser { trading_user: *address },
                    _ => panic!("link tag {tag}"),
                }
            }),
            active_staking_discount: StakingDiscount { bps_of_max_supply: a[0], discount: a[1] },
        }
    }

    /// Every reply of the interpreted #115 arm 21 (RE-012-i11361-user-fees-reply).
    #[test]
    fn the_writer_matches_node_115() {
        let replies = include_str!("../../../research/work-items/RE-012-i11361-user-fees-reply/replies.tsv");
        let mut count = 0;
        for line in replies.lines().filter(|line| line.starts_with("userFees\t")) {
            let fields: Vec<_> = line.split('\t').collect();
            assert_eq!((fields[2], fields[3]), ("21", "200"), "{line}");
            assert_eq!(reply(&parse(fields[1])).json(), fields[4], "{line}");
            count += 1;
        }
        assert_eq!(count, 5);
    }

    #[test]
    fn dates_follow_the_proleptic_calendar() {
        assert_eq!(date(0), "1970-01-01");
        assert_eq!(date(-1), "1969-12-31");
        assert_eq!(date(11_016), "2000-02-29");
        assert_eq!(date(2_932_896), "9999-12-31");
        assert_eq!(date(2_932_897), "+10000-01-01");
        assert_eq!(date(-719_529), "-0001-12-31");
    }
}
