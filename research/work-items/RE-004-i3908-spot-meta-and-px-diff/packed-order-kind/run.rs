use node115_assets::{
    MetaError, Pdi, PerpAsset, PerpAssetMeta, PerpMeta,
    perp_grid::{GridError, OrderKind},
};
use std::io::BufRead;

fn main() {
    for row in std::io::stdin().lock().lines() {
        let row = row.unwrap();
        let mut fields = row.split_whitespace();
        let id = PerpAsset(fields.next().unwrap().parse().unwrap());
        let decimals = fields.next().unwrap().parse().unwrap();
        let hex = fields.next().unwrap();
        let wire = std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap());
        let meta = PerpMeta::new(
            Pdi(1),
            vec![
                PerpAssetMeta {
                    name: "X".into(),
                    sz_decimals: decimals,
                    max_leverage: 1
                };
                2
            ],
        );
        match meta.convert_order_kind(id, &wire) {
            Ok(OrderKind::Plain(s)) => println!("1a2 {s} 2"),
            Ok(OrderKind::Trigger {
                price,
                market,
                kind,
            }) => println!("1a2 {} {market} {kind}", price.raw()),
            Err(GridError::Metadata(MetaError::InvalidPerpSzDecimals(_))) => println!("precision"),
            Err(GridError::Metadata(
                MetaError::PdiMismatch { .. } | MetaError::PerpOutOfBounds { .. },
            )) => println!("lookup"),
            Err(e) => println!("{:x}", e.rejection_tag().unwrap()),
        }
    }
}
