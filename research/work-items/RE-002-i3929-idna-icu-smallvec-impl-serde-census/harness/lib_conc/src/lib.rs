#![forbid(unsafe_code)]

use chrono::{DateTime, Datelike, FixedOffset, NaiveDate, NaiveDateTime, NaiveTime, TimeDelta, Timelike, Utc};
use clap::{App, Arg, SubCommand};
use icu_normalizer::{ComposingNormalizer, DecomposingNormalizer};
use idna::{AsciiDenyList, Config, domain_to_ascii, domain_to_ascii_cow, domain_to_ascii_strict, domain_to_unicode};
use primitive_types::{H160, H256, H512, U128, U256, U512};
use smallvec::SmallVec;
use std::hint::black_box;
use std::str::FromStr;

#[inline(never)]
pub fn exercise_idna_and_icu(host: &str) -> usize {
    let a1 = domain_to_ascii(host);
    let a2 = domain_to_ascii_strict(host);
    let a3 = domain_to_ascii_cow(host.as_bytes(), AsciiDenyList::URL);
    let u1 = domain_to_unicode(host);
    let cfg = Config::default()
        .use_std3_ascii_rules(true)
        .verify_dns_length(true)
        .check_hyphens(true);
    let c1 = cfg.to_ascii(host);
    let c2 = cfg.to_unicode(host);
    let uts = idna::uts46::Uts46::new();
    let u_a = uts.to_ascii(host.as_bytes(), AsciiDenyList::URL, idna::uts46::Hyphens::Allow, idna::uts46::DnsLength::Verify);
    let u_u = uts.to_unicode(host.as_bytes(), AsciiDenyList::URL, idna::uts46::Hyphens::Allow);

    let nfc = ComposingNormalizer::new_nfc();
    let nfkc = ComposingNormalizer::new_nfkc();
    let nfd = DecomposingNormalizer::new_nfd();
    let nfkd = DecomposingNormalizer::new_nfkd();
    let s1 = nfc.normalize(host);
    let s2 = nfkc.normalize(host);
    let s3 = nfd.normalize(host);
    let s4 = nfkd.normalize(host);
    let b1 = nfc.is_normalized(host);
    let b2 = nfd.is_normalized(host);
    let i1: String = nfc.normalize_iter(host.chars()).collect();
    let i2: String = nfd.normalize_iter(host.chars()).collect();

    black_box((a1, a2, a3, u1, c1, c2, u_a, u_u, s1, s2, s3, s4, b1, b2, i1, i2));
    host.len()
}

#[inline(never)]
pub fn exercise_clap(args: &[String]) -> usize {
    let mut app = App::new("hl-node")
        .version("0.1.0")
        .author("hl")
        .about("node")
        .arg(Arg::with_name("chain").long("chain").takes_value(true).possible_values(&["Mainnet", "Testnet"]))
        .arg(Arg::with_name("verbose").short("v").long("verbose").multiple(true))
        .arg(Arg::with_name("config").short("c").long("config").takes_value(true).default_value("cfg.json"))
        .subcommand(
            SubCommand::with_name("run")
                .about("run node")
                .arg(Arg::with_name("replica").long("replica-cmds-style").takes_value(true)),
        );
    let mut help = Vec::new();
    let _ = app.write_help(&mut help);
    let m = app.get_matches_from_safe(args.iter().map(|s| s.as_str()));
    black_box((m, &help));
    help.len()
}

#[inline(never)]
pub fn exercise_chrono(s: &str, secs: i64, nsecs: u32) -> i64 {
    let dt = DateTime::<Utc>::from_timestamp(secs, nsecs).unwrap_or_else(Utc::now);
    let ndt = dt.naive_utc();
    let nd = ndt.date();
    let nt = ndt.time();
    let td = TimeDelta::seconds(secs % 100000);
    let nd_add = nd + td;
    let nd_sub = nd - td;
    let dt_add = dt + td;
    let dt_sub = dt - td;
    let f1 = dt.to_rfc3339();
    let f2 = dt.to_rfc2822();
    let f3 = dt.format("%Y-%m-%dT%H:%M:%S%.f%:z").to_string();
    let f4 = nd.format("%Y-%m-%d").to_string();
    let f5 = nt.format("%H:%M:%S%.3f").to_string();
    let p1 = DateTime::parse_from_rfc3339(s);
    let p2 = DateTime::parse_from_rfc2822(s);
    let p3 = NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S");
    let p4 = NaiveDate::parse_from_str(s, "%Y-%m-%d");
    let p5 = NaiveTime::parse_from_str(s, "%H:%M:%S");
    let p6 = s.parse::<DateTime<Utc>>();
    let p7 = s.parse::<DateTime<FixedOffset>>();
    let j1 = serde_json::to_string(&dt).unwrap_or_default();
    let j2: Result<DateTime<Utc>, _> = serde_json::from_str(&j1);
    let j3 = serde_json::to_string(&nd).unwrap_or_default();
    let j4: Result<NaiveDate, _> = serde_json::from_str(&j3);
    let j5 = serde_json::to_string(&ndt).unwrap_or_default();
    let j6: Result<NaiveDateTime, _> = serde_json::from_str(&j5);
    let (y, m, d, h) = (nd.year(), nd.month(), nd.day(), nt.hour());
    black_box((nd_add, nd_sub, dt_add, dt_sub, f1, f2, f3, f4, f5, p1, p2, p3, p4, p5, p6, p7, j2, j4, j6, y, m, d, h));
    dt.timestamp()
}

#[inline(never)]
pub fn exercise_primitive_types(s: &str, v: u64) -> U256 {
    let u128_v = U128::from_dec_str(s).unwrap_or_else(|_| U128::from(v));
    let u256_v = U256::from_dec_str(s).unwrap_or_else(|_| U256::from(v));
    let u256_h = U256::from_str(s).unwrap_or(u256_v);
    let u512_v = U512::from_dec_str(s).unwrap_or_else(|_| U512::from(v));
    let (q, r) = u256_v.div_mod(U256::from(v.max(1)));
    let fm = u256_v.full_mul(u256_h);
    let pw = u256_v.overflowing_pow(U256::from(3u64));
    let disp = format!("{u128_v} {u256_v} {u512_v} {u256_v:#x} {u256_v:X}");
    let j128 = serde_json::to_string(&u128_v).unwrap_or_default();
    let d128: Result<U128, _> = serde_json::from_str(&j128);
    let j256 = serde_json::to_string(&u256_v).unwrap_or_default();
    let d256: Result<U256, _> = serde_json::from_str(&j256);
    let j512 = serde_json::to_string(&u512_v).unwrap_or_default();
    let d512: Result<U512, _> = serde_json::from_str(&j512);
    let h160 = H160::from_str(s).unwrap_or_default();
    let h256 = H256::from_str(s).unwrap_or_default();
    let h512 = H512::from_str(s).unwrap_or_default();
    let jh1 = serde_json::to_string(&h160).unwrap_or_default();
    let dh1: Result<H160, _> = serde_json::from_str(&jh1);
    let jh2 = serde_json::to_string(&h256).unwrap_or_default();
    let dh2: Result<H256, _> = serde_json::from_str(&jh2);
    let jh3 = serde_json::to_string(&h512).unwrap_or_default();
    let dh3: Result<H512, _> = serde_json::from_str(&jh3);
    black_box((q, r, fm, pw, disp, d128, d256, d512, dh1, dh2, dh3));
    u256_v
}

#[inline(never)]
pub fn exercise_smallvec_and_want(n: usize) -> usize {
    let mut sv8: SmallVec<[u8; 8]> = SmallVec::new();
    let mut sv16: SmallVec<[u8; 16]> = SmallVec::new();
    let mut sv32: SmallVec<[u8; 32]> = SmallVec::new();
    let mut sv64: SmallVec<[u8; 64]> = SmallVec::new();
    let mut svu64: SmallVec<[u64; 4]> = SmallVec::new();
    let mut svusize: SmallVec<[usize; 8]> = SmallVec::new();
    for i in 0..n {
        sv8.push(i as u8);
        sv16.push(i as u8);
        sv32.push(i as u8);
        sv64.push(i as u8);
        svu64.push(i as u64);
        svusize.push(i);
    }
    sv8.reserve(n * 2);
    sv16.grow(n * 3);
    sv32.extend_from_slice(&[1, 2, 3, 4]);
    if !sv64.is_empty() {
        sv64.insert(0, 9);
        sv64.remove(0);
    }
    let _d: Vec<u64> = svu64.drain(..).collect();

    let (mut gv, mut tk) = want::new();
    tk.want();
    let _ = gv.is_wanting();
    tk.cancel();
    let _ = gv.is_canceled();
    black_box((sv8, sv16, sv32, sv64, svu64, svusize, gv, tk));
    n
}
