//! The spot system order 0x54c9200 (and its copies 0x54c8bf0 / 0x2bedf20,
//! identical on every line), run from its entry by
//! `research/work-items/RE-008-node115-begin-block-spot-dust-place/verify.py`
//! with the insert, settle, flush, drop and the 0x64e78e0 call stubbed.
//! Columns: name, clock words, users (tag:map), books, pair/px/size/origin/
//! kind, insert result, events, observation.
use exchange::clock::ExchangeTime;
use exchange::spot_status::SpotOrderKind;
use exchange::spot_system_order::{
    check_book, system_order_result, sweeps_token0, SystemOrderResult, SystemSpotOrder,
    DUST_CONVERSION_KIND,
};

const VECTORS: &str = include_str!("data/begin_block_spot_dust_place_115.tsv");

fn nums(s: &str, sep: char) -> Vec<u64> {
    if s == "-" || s.is_empty() {
        return Vec::new();
    }
    s.split(sep).map(|v| v.parse().unwrap()).collect()
}

fn pairs(s: &str) -> Vec<(u64, u64)> {
    if s == "-" || s.is_empty() {
        return Vec::new();
    }
    s.split(',')
        .map(|e| {
            let v = nums(e, '/');
            (v[0], v[1])
        })
        .collect()
}

/// Token 0's total in a printed balance map (ring `rH/C:..`, tree `t:..`,
/// two-level tree `t2:root[leaf][leaf]`).
fn token0(map: &str) -> Option<u64> {
    let entries: Vec<(u64, u64)> = if let Some(rest) = map.strip_prefix("t2:") {
        let mut all = Vec::new();
        for part in rest.split(['[', ']']) {
            all.extend(pairs(part));
        }
        all
    } else if let Some(rest) = map.strip_prefix("t:") {
        pairs(rest)
    } else {
        pairs(map.split_once(':').unwrap().1)
    };
    entries.iter().find(|e| e.0 == 0).map(|e| e.1)
}

fn expected(cols: &[&str]) -> String {
    let clock = nums(cols[1], '/');
    let now = ExchangeTime::from_words([clock[0] as u32, clock[1] as u32, clock[2] as u32])
        .expect("valid clock");
    let system = if cols[2] == "-" {
        None
    } else {
        cols[2]
            .split(' ')
            .find_map(|u| u.strip_prefix("ee:"))
            .and_then(token0)
    };
    let books: u64 = cols[3].parse().unwrap();
    let o: Vec<&str> = cols[4].split('/').collect();
    let (pair, px, sz, origin, kind) = (
        o[0].parse().unwrap(),
        o[1].parse().unwrap(),
        o[2].parse().unwrap(),
        o[3],
        o[4].parse().unwrap(),
    );
    let events = cols[6].to_string();

    let sweep = sweeps_token0(system);
    let mut parts = vec![
        if sweep { "lazy=row+f01c0" } else { "lazy=row" }.to_string(),
        if sweep { "sweep=0/0" } else { "sweep=-" }.to_string(),
    ];
    if check_book(pair, books).is_err() {
        parts.push("panic book".into());
        return parts.join(" | ");
    }
    let order = SystemSpotOrder::new(pair, px, sz, kind, now);
    let req = order.insert_request(0);
    parts.push(format!(
        "insert book={} prio=0 szt=1 sz={} o10=0 o20=0 v0=0 v1=8 v2=0 kind={} o58={} px={} ts={} \
         ro={} cl={} side={} ob8=0 user=ee tif={} rest=a5",
        order.pair,
        req.sz.0,
        order.kind,
        1u64 << 63,
        req.limit_px.0,
        req.timestamp,
        u8::from(req.reduce_only),
        u8::from(req.cloid.is_some()),
        req.side as u8,
        req.tif.tag(),
    ));
    assert!(req.user == [0xee; 20]);
    let (r, notionals, word);
    if let Some(e) = cols[5].strip_prefix("err:") {
        let w = nums(e, ',');
        r = system_order_result(Err([w[0], w[1], w[2], w[3]]));
    } else {
        let f: Vec<&str> = cols[5].strip_prefix("ok:").unwrap().split(':').collect();
        notionals = nums(f[0], ',');
        word = f[1].parse::<u64>().unwrap();
        parts.push(format!("settle n={} origin={origin} r8=0 r9=0", notionals.len()));
        parts.push("drop fills".into());
        r = system_order_result(Ok((&notionals, word)));
    }
    parts.push(format!("flush {events}"));
    if let SystemOrderResult::Placed {
        overflow_reports, ..
    } = r
    {
        if overflow_reports > 0 {
            parts.push(format!("overflow={overflow_reports}"));
        }
    }
    let w = r.words();
    parts.push(format!("out {} {} {} {}", w[0], w[1], w[2], w[3]));
    parts.join(" | ")
}

#[test]
fn system_spot_order_matches_115() {
    let mut n = 0;
    for line in VECTORS.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(cols.len(), 8, "{line}");
        assert_eq!(expected(&cols), cols[7], "{}", cols[0]);
        n += 1;
    }
    assert_eq!(n, 50);
}

#[test]
fn dust_conversion_kind_names_spot_dust_conversion() {
    let now = ExchangeTime::from_words([0xfd0016, 25, 0]).unwrap();
    let order = SystemSpotOrder::new(1, 2, 3, DUST_CONVERSION_KIND, now);
    assert_eq!(order.kind(), Some(SpotOrderKind::SpotDustConversion));
    assert_eq!(order.kind().unwrap().name(), "Spot Dust Conversion");
    assert_eq!(
        SystemSpotOrder::new(1, 2, 3, 0, now).kind(),
        Some(SpotOrderKind::Limit)
    );
    assert_eq!(SystemSpotOrder::new(1, 2, 3, 11, now).kind(), None);
}
