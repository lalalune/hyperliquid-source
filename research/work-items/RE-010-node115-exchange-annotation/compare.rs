use exchange::{
    action_wire::user::nested::perp::PerpAnnotation,
    annotation::Annotation,
    assets::{Pdi, PerpAsset, PerpAssetMeta, PerpMeta},
    clock::ExchangeTime,
    dex_registry::{
        disabled_record::{Date, Time, Timestamp},
        disabled_state_codec::DisabledState,
        registry::Pdi as Slot,
        schema::{DexMetadata, Hip3Limits, Hip3Schema, Hip3State},
        sub_deployers::{Hip3DeployAction, SubDeployers},
    },
    halt::PerpDeployError,
    orchestrator::Exchange,
    Address,
};
use std::io::{self, BufRead};

fn key(n: u8) -> Address {
    let mut k = [7; 20];
    k[19] = n;
    k
}

fn output(s: &str) -> String {
    if s.is_empty() {
        return "_".into();
    }
    s.bytes().map(|b| format!("{b:02x}")).collect()
}
fn decode(s: &str) -> String {
    if s == "_" {
        return String::new();
    }
    String::from_utf8(
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect(),
    )
    .unwrap()
}
fn market(pdi: u64, names: &[&str]) -> PerpMeta {
    PerpMeta::new(
        Pdi(pdi),
        names
            .iter()
            .map(|name| PerpAssetMeta {
                name: name.to_string(),
                sz_decimals: 0,
                max_leverage: 1,
            })
            .collect(),
    )
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut it = line.split_whitespace();
        let mut num = || it.next().unwrap().parse::<u32>().unwrap();
        let mode = num();
        let disabled_state = DisabledState::from_tag(num() as u8).unwrap();
        let previous = ExchangeTime::from_words([num(), num(), num()]);
        let now = ExchangeTime::from_words([num(), num(), num()]).unwrap();
        let coin = decode(it.next().unwrap());
        let category = decode(it.next().unwrap());
        let description = decode(it.next().unwrap());
        let name = it.next().unwrap();
        let name = (name != "-").then(|| decode(name));
        let words = it.map(decode).collect::<Vec<_>>();
        let deployer = key(1);
        let mut sub_deployers = SubDeployers::default();
        sub_deployers.grant(
            if mode == 2 {
                Hip3DeployAction::HaltTrading
            } else {
                Hip3DeployAction::SetPerpAnnotation
            },
            key(if mode == 3 { 3 } else { 2 }),
        );
        let caller = if mode == 0 { deployer } else { key(2) };
        let last_settlement_time = Timestamp {
            date: Date::new(2024, 1).unwrap(),
            time: Time::new(60, 500).unwrap(),
        };
        let mut exchange = Exchange::new();
        exchange
            .dex_registry
            .register_main(
                DexMetadata::Main {
                    asset_to_recent_oi: vec![],
                    override_max_oi_per_second: vec![],
                    reset_recent_oi_bucket_guard: Default::default(),
                    assets_at_open_interest_cap: Default::default(),
                },
                Default::default(),
            )
            .unwrap();
        exchange
            .dex_registry
            .register_hip3(
                DexMetadata::Hip3 {
                    schema: Box::new(Hip3Schema {
                        name: "abc".into(),
                        full_name: String::new(),
                        deployer,
                        oracle_updater: None,
                        fee_recipient: None,
                        asset_to_oi_cap: Default::default(),
                        sub_deployers,
                    }),
                    state: Hip3State {
                        last_settlement_time,
                        deploy_time: last_settlement_time,
                        n_reserve_deployments_used: 0,
                        disabled_state,
                        m: true,
                    },
                    limits: Hip3Limits {
                        total_oi_cap2: 0,
                        oi_sz_cap_per_perp: 0,
                        max_transfer_ntl2: 0,
                        max_under_initial_margin_transfer_ntl2: 0,
                        daily_px_range: std::num::NonZeroU64::MIN,
                        max_n_users_with_positions: 0,
                    },
                    backstop_liquidator_state: None,
                    ss: None,
                    df: None,
                },
                Default::default(),
            )
            .unwrap();
        exchange
            .dex_registry
            .get_mut(Slot(0))
            .unwrap()
            .clearinghouse
            .perp_meta = market(0, &["BTC"]);
        let ch = &mut exchange
            .dex_registry
            .get_mut(Slot(1))
            .unwrap()
            .clearinghouse;
        ch.perp_meta = market(1, &["abc:B", "abc:A", "abc:C"]);
        for i in 10000..=10002 {
            let updated_at = if i == 10001 {
                let Some(time) = previous else { continue };
                time
            } else {
                last_settlement_time.into()
            };
            ch.annotations.insert(
                PerpAsset(i),
                Annotation {
                    category: "old".into(),
                    description: "first".into(),
                    display_name: Some("name".into()),
                    keywords: vec!["k".into()],
                    updated_at,
                },
            );
        }
        let action = PerpAnnotation {
            coin: &coin,
            category: &category,
            description: &description,
            display_name: name.as_deref(),
            keywords: words.iter().map(String::as_str).collect(),
        };
        match exchange.set_perp_annotation(&action, caller, now) {
            Ok(()) => print!("418 -"),
            Err(e) => {
                let msg = match &e {
                    PerpDeployError::UnknownCoin(c) => output(c),
                    PerpDeployError::Message(s) => output(s),
                    _ => "-".into(),
                };
                print!("{} {msg}", e.tag().unwrap());
            }
        }
        assert!(exchange
            .dex_registry
            .get(Slot(0))
            .unwrap()
            .clearinghouse
            .annotations
            .is_empty());
        for (k, row) in &exchange
            .dex_registry
            .get(Slot(1))
            .unwrap()
            .clearinghouse
            .annotations
        {
            print!(
                " {} {} {} {}",
                k.0,
                output(&row.category),
                output(&row.description),
                row.display_name
                    .as_deref()
                    .map(output)
                    .unwrap_or_else(|| "-".into())
            );
            for s in &row.keywords {
                print!(" {}", output(s));
            }
            for n in row.updated_at.words() {
                print!(" {n}");
            }
        }
        println!();
    }
}
