//! Compare node #115 fixed and trailing stored orders.
use exchange::{
    assets::{Pdi, PerpAsset, PerpAssetMeta, PerpMeta, Px, Side, Sz},
    clock::ExchangeTime,
    orderbook::{tif_name_codec::Tif, InsertOrderRequest, Tpsl, TriggerCondition},
    perp_stored_status::{PerpTriggerRule, Retracement},
    perp_trigger_cleanup::{PerpStoredOrder, PerpStoredRemoval},
};
use std::io::{self, BufRead};

fn hex(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "-".into();
    }
    bytes.iter().map(|v| format!("{v:02x}")).collect()
}

fn main() {
    for line in io::stdin().lock().lines() {
        let fields: Vec<i128> = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let [fixed,side,market,stop,price,trigger,distance,absolute,best,present,size,reduce,asset,decimals,oid,client,tag,code,timestamp]:[i128;19]=fields.try_into().unwrap();
        let asset = PerpAsset(asset as u64);
        let name = ["ABC", "", "dex:XYZ", "Wide-Name-0123456789"][tag as usize % 4];
        let meta = PerpMeta::new(
            Pdi(asset.pdi().0),
            vec![
                PerpAssetMeta {
                    name: name.into(),
                    sz_decimals: decimals as u8,
                    max_leverage: 25
                };
                2
            ],
        );
        let order = InsertOrderRequest {
            oid: oid as u64,
            user: [tag as u8; 20],
            side: Side::from_raw_byte(side as u8),
            limit_px: Px(price as u64),
            sz: Sz(if present == 0 { 0 } else { size as u64 }),
            timestamp: timestamp as u64,
            reduce_only: reduce != 0,
            tif: Tif::Gtc,
            cloid: (client != 0).then(|| std::array::from_fn(|i| i as u8)),
        };
        let condition = TriggerCondition {
            is_market: market != 0,
            trigger_px: Px(trigger as u64),
            tpsl: if stop != 0 { Tpsl::Sl } else { Tpsl::Tp },
        };
        let rule = if fixed != 0 {
            PerpTriggerRule::Fixed {
                condition,
                unspecified: present == 0,
            }
        } else {
            PerpTriggerRule::Trailing {
                activation: condition.trigger_px,
                description: condition.description(),
                best: Px(best as u64),
                retracement: if absolute != 0 {
                    Retracement::Price(Px(distance as u64))
                } else {
                    Retracement::Fraction(distance as u64)
                },
            }
        };
        let removal = PerpStoredRemoval {
            removed: PerpStoredOrder {
                order,
                rule,
                parent_oid: None,
                peer_oid: None,
                child_oids: vec![],
            },
            code: code as u8,
        };
        let event = removal
            .describe(
                &meta,
                asset,
                ExchangeTime::from_words([0xf6401a, 700, 3]).unwrap(),
            )
            .unwrap();
        let packed = event.time.words().map(u32::to_le_bytes).concat();
        let condition = event.condition.render(|n| n.to_bits().to_string());
        println!(
            "3 {} {} {} {} {} {} {} {} {} {} 1 {} {} {} {} 5 {} {} {}",
            hex(event.symbol.as_bytes()),
            hex(condition.as_bytes()),
            hex(event.description.as_bytes()),
            event.price.to_bits(),
            event.size.to_bits(),
            event.oid,
            event.timestamp,
            event.trigger_price.to_bits(),
            event.size.to_bits(),
            event.side.as_u8(),
            u8::from(event.unspecified),
            u8::from(event.reduce_only),
            u8::from(event.client_id.is_some()),
            event.client_id.map_or(0, u128::from_le_bytes),
            hex(&packed),
            hex(&event.user),
            event.status
        );
    }
}
