//! Compare the two callers' ordinary, childless order descriptions on node #115.
use exchange::{
    assets::{Pdi, PerpAsset, PerpAssetMeta, PerpMeta, Px, Side, Sz},
    clock::ExchangeTime,
    orderbook::{tif_name_codec::Tif, InsertOrderRequest},
    perp_status::PerpOrderStatus,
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
            .map(|v| v.parse().unwrap())
            .collect();
        let [raw,side,tif,price,lots,reduce,pos,_,_,_,_,decimals,tag,_,_,_,_,now,nanos,client,oid,_,traded,code]:[i128;24]=fields.try_into().unwrap();
        let asset = PerpAsset(raw as u64);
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
        let time = |seconds| ExchangeTime::from_words([0xf6401a, seconds, nanos as u32]).unwrap();
        let requested = if lots == 0 {
            pos.unsigned_abs() as u64
        } else {
            lots as u64
        };
        let admitted = if reduce != 0 {
            requested.min(pos.unsigned_abs() as u64)
        } else {
            requested
        };
        let order = InsertOrderRequest {
            oid: oid as u64,
            user: [tag as u8; 20],
            side: Side::from_raw_byte(side as u8),
            limit_px: Px(price as u64),
            sz: Sz(requested),
            timestamp: time(now as u32).unix_millis(),
            reduce_only: reduce != 0,
            tif: [
                Tif::Alo,
                Tif::Ioc,
                Tif::Gtc,
                Tif::FrontendMarket,
                Tif::LiquidationMarket,
            ][tif as usize],
            cloid: (client != 0).then(|| std::array::from_fn(|i| i as u8)),
        };
        let event = PerpOrderStatus::describe(
            &meta,
            asset,
            &order,
            Sz(admitted - traded as u64),
            lots == 0,
            time(now as u32 + u32::from(code != 0)),
            if code == 0 { 1 } else { code as u8 },
        )
        .unwrap();
        let packed = event.time.words().map(u32::to_le_bytes).concat();
        println!(
            "{admitted} {requested} 3 {} N/A {:?} {} {} {} {} 0 {} {} 0 {} {} {} {} {} {} {} {}",
            hex(event.symbol.as_bytes()),
            event.description,
            event.price.to_bits(),
            event.size.to_bits(),
            event.oid,
            event.timestamp,
            event.original_size.to_bits(),
            event.side.as_u8(),
            u8::from(event.unspecified),
            u8::from(event.reduce_only),
            u8::from(event.client_id.is_some()),
            event.client_id.map_or(0, u128::from_le_bytes),
            event.tif.tag(),
            hex(&packed),
            hex(&event.user),
            event.status
        );
    }
}
