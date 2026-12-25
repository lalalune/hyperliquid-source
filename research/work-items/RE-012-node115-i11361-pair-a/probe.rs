// SPDX-License-Identifier: MIT
//! Bounded projection from one height-pinned #115 compact image. No sockets.
use global_constants::ChainName;
use info_api::handler::{InfoApiServer, InfoStateSnapshot};
use info_api::response::extended::exchange_status_json;
use node115_checkpoint_clock_text::{read_compact_checkpoint_clocks, time_producer::from_ce_day};
use node115_date_time_display::{Date, Output, Time, render};
use std::{
    io::{self, Read},
    net::Ipv4Addr,
};

fn stamp([packed, sec, ns]: [u32; 3]) -> Option<(Output, u64)> {
    let year = (packed as i32) >> 13;
    let ordinal = (packed >> 4) & 511;
    let date = Date::new(year, ordinal as u16)?;
    let time = Time::new(sec, ns)?;
    let y = i64::from(year) - 1;
    let ce = y * 365 + y.div_euclid(4) - y.div_euclid(100) + y.div_euclid(400) + i64::from(ordinal);
    // Local admission rule. Do not compare inconsistent flag nibbles.
    if from_ce_day(ce.try_into().ok()?)?.packed != packed as i32 {
        return None;
    }
    let ms = ((ce - 719163) * 86400 + i64::from(sec)) * 1000 + i64::from(ns / 1_000_000);
    Some((render(date, time), ms.max(0) as u64))
}

fn snapshot(image: &[u8], height: u64) -> Option<InfoStateSnapshot> {
    let [now, _] = read_compact_checkpoint_clocks(image, height).ok()?;
    let end = std::array::from_fn(|n| {
        let offset = 0x4294 + n * 4;
        u32::from_le_bytes(image[offset..offset + 4].try_into().unwrap())
    });
    let (clock, ms) = stamp(now)?;
    let (until, _) = stamp(end)?;
    let key = |[d, s, n]: [u32; 3]| (d as i32, s, n);
    let mut state = InfoStateSnapshot::new(ChainName::Mainnet, height, ms);
    if key(now) < key(end) {
        state.exchange_special_statuses = Some(vec![format!(
            "time={} before post_only_until_time={}",
            clock.as_str(),
            until.as_str()
        )]);
    }
    Some(state)
}

fn main() {
    let mut image = Vec::new();
    io::stdin().read_to_end(&mut image).unwrap();
    let Some(state) = snapshot(&image, 41) else {
        println!("unavailable");
        return;
    };
    // Isolate the integrated handler expression with the same time input.
    let baseline = exchange_status_json(None, state.exchange_time_ms);
    let response = InfoApiServer::new(state).handle_post(
        Ipv4Addr::LOCALHOST.into(),
        br#"{"type":"exchangeStatus"}"#,
        0.0,
    );
    println!("{}\t{}\t{}", baseline, response.status, response.body);
}
