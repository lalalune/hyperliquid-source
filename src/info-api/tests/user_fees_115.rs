//! RE-015 #3921: the info-api `userFees` writer against the five #115 replies that
//! `RE-012-i11361-user-fees-reply` interpreted from the selector arm 21 (`0x2ef9110` ->
//! `0x2ed6f70`). Each payload of `replies.tsv` is rebuilt as a `UserFeesSnapshot` (f64 values
//! through `wire_amount`, the node's quoted f64 text; dates as chrono's `NaiveDate` text) and
//! must give the #115 body byte for byte, also when served by `InfoApiServer`.

use std::net::{IpAddr, Ipv4Addr};

use global_constants::ChainName;
use info_api::handler::{InfoApiServer, InfoStateSnapshot};
use info_api::response::extended::{
    DailyUserVlmEntry, FeeScheduleSnapshot, FeeTrialSnapshot, MmFeeTier, StakingDiscountTier,
    StakingLinkStatus, UserFeesSnapshot, VipFeeTier,
};
use info_api::response::wire_amount;

const REPLIES: &str =
    include_str!("../../../research/work-items/RE-012-i11361-user-fees-reply/replies.tsv");

/// A value of the packet's `input` column: `[..]` list, `f<16 hex>` f64 bits, `a<hex>` address,
/// `-` none, else a signed integer.
#[derive(Debug)]
enum V {
    None,
    F(f64),
    I(i128),
    A([u8; 20]),
    L(Vec<V>),
}

fn parse(s: &[u8], at: &mut usize) -> V {
    let start = *at;
    if s[*at] == b'[' {
        *at += 1;
        let mut items = Vec::new();
        while s[*at] != b']' {
            items.push(parse(s, at));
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

impl V {
    fn f(&self) -> String {
        match self {
            V::F(x) => wire_amount(*x),
            v => panic!("not f64: {v:?}"),
        }
    }
    fn i(&self) -> i128 {
        match self {
            V::I(x) => *x,
            v => panic!("not an integer: {v:?}"),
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

/// chrono's `NaiveDate` Display for a day number since 1970-01-01 (proleptic Gregorian):
/// four digits for years 0 to 9999, else a sign and at least four digits.
fn date(days: i64) -> String {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    if (0..=9999).contains(&year) {
        format!("{year:04}-{month:02}-{day:02}")
    } else {
        format!("{year:+05}-{month:02}-{day:02}")
    }
}

fn snapshot(input: &V) -> UserFeesSnapshot {
    let [daily, vip, mm, stake, schedule, user, trial, next, active, link] = input.l() else {
        panic!("ten fields")
    };
    let f = |v: &V| v.l().iter().map(V::f).collect::<Vec<_>>();
    let (s, u, a) = (f(schedule), f(user), f(active));
    let tier = |r: Vec<String>| StakingDiscountTier {
        bps_of_max_supply: r[0].clone(),
        discount: r[1].clone(),
    };
    UserFeesSnapshot {
        daily_user_vlm: daily
            .l()
            .iter()
            .map(|r| {
                let r = r.l();
                DailyUserVlmEntry {
                    date: date(i64::try_from(r[0].i()).unwrap()),
                    user_cross: r[1].f(),
                    user_add: r[2].f(),
                    exchange: r[3].f(),
                }
            })
            .collect(),
        fee_schedule: FeeScheduleSnapshot {
            cross: s[0].clone(),
            add: s[1].clone(),
            spot_cross: s[2].clone(),
            spot_add: s[3].clone(),
            referral_discount: s[4].clone(),
            vip: vip
                .l()
                .iter()
                .map(|r| {
                    let r = f(r);
                    VipFeeTier {
                        ntl_cutoff: r[0].clone(),
                        cross: r[1].clone(),
                        add: r[2].clone(),
                        spot_cross: r[3].clone(),
                        spot_add: r[4].clone(),
                    }
                })
                .collect(),
            mm: mm
                .l()
                .iter()
                .map(|r| {
                    let r = f(r);
                    MmFeeTier {
                        maker_fraction_cutoff: r[0].clone(),
                        add: r[1].clone(),
                    }
                })
                .collect(),
            staking_discount_tiers: stake.l().iter().map(|r| tier(f(r))).collect(),
        },
        user_cross_rate: u[0].clone(),
        user_add_rate: u[1].clone(),
        user_spot_cross_rate: u[2].clone(),
        user_spot_add_rate: u[3].clone(),
        active_referral_discount: u[4].clone(),
        fee_trial_escrow: u[5].clone(),
        trial: trial.opt().map(|t| {
            let t = t.l();
            FeeTrialSnapshot {
                perp_cross_base_rate: t[0].f(),
                perp_add_base_rate: t[1].f(),
                spot_cross_base_rate: t[2].f(),
                spot_add_base_rate: t[3].f(),
                end_timestamp: u64::try_from(t[4].i()).unwrap(),
            }
        }),
        next_trial_available_timestamp: next.opt().map(|v| u64::try_from(v.i()).unwrap()),
        staking_link: link.opt().map(|l| {
            let (tag, V::A(address)) = (l.l()[0].i(), &l.l()[1]) else {
                panic!("link")
            };
            match tag {
                0 => StakingLinkStatus::Requested {
                    staking_user: *address,
                },
                1 => StakingLinkStatus::TradingUser {
                    staking_user: *address,
                },
                2 => StakingLinkStatus::StakingUser {
                    trading_user: *address,
                },
                _ => panic!("link tag {tag}"),
            }
        }),
        active_staking_discount: tier(a),
    }
}

fn rows() -> Vec<(UserFeesSnapshot, &'static str)> {
    let mut lines = REPLIES.lines();
    assert_eq!(lines.next(), Some("kind\tinput\tarm\tstatus\tbody"));
    lines
        .map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            assert_eq!(f.len(), 5, "{line}");
            assert_eq!((f[0], f[2], f[3]), ("userFees", "21", "200"));
            let mut at = 0;
            (snapshot(&parse(f[1].as_bytes(), &mut at)), f[4])
        })
        .collect()
}

#[test]
fn node115_user_fees_bodies_match_the_writer() {
    let rows = rows();
    assert_eq!(rows.len(), 5);
    for (i, (fees, body)) in rows.iter().enumerate() {
        assert_eq!(fees.to_json(), *body, "reply {i}");
    }
}

#[test]
fn node115_user_fees_served_by_the_handler() {
    let user = [0x5a; 20];
    let hex: String = user.iter().map(|b| format!("{b:02x}")).collect();
    for (fees, body) in rows() {
        let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
        snap.user_fees.insert(user, fees);
        let req = format!(r#"{{"type":"userFees","user":"0x{hex}"}}"#);
        let out = InfoApiServer::new(snap).handle_post(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            req.as_bytes(),
            0.001,
        );
        assert_eq!((out.status, out.body.as_str()), (200, body));
    }
}

/// The node writes every key: an empty trial, next-trial time and link are `null`, and the
/// active staking discount is always an object.
#[test]
fn empty_fields_are_written_as_null() {
    let json = UserFeesSnapshot::default().to_json();
    for needle in [
        r#""trial":null,"#,
        r#""nextTrialAvailableTimestamp":null,"#,
        r#""stakingLink":null,"#,
        r#""activeStakingDiscount":{"bpsOfMaxSupply":"0.0","discount":"0.0"}}"#,
        r#""tiers":{"vip":[],"mm":[]},"referralDiscount":"0.04","stakingDiscountTiers":[]}"#,
    ] {
        assert!(json.contains(needle), "{needle} in {json}");
    }
    assert_eq!(date(0), "1970-01-01");
    assert_eq!(date(-719_529), "-0001-12-31");
    assert_eq!(date(2_932_897), "+10000-01-01");
}
