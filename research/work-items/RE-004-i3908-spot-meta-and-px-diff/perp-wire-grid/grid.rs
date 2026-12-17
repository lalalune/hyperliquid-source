use node115_assets::{Pdi, PerpAsset, PerpAssetMeta, PerpMeta, perp_grid::GridError};
use std::io::BufRead;

fn main() {
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace().map(|x| x.parse::<u64>().unwrap());
        let mut next = || fields.next().unwrap();
        let d = next() as u8;
        let id = PerpAsset(next());
        let price = next();
        let size = next();
        let trigger = fields.next();
        let row = |sz_decimals| PerpAssetMeta {
            name: String::new(),
            sz_decimals,
            max_leverage: 1,
        };
        let meta = PerpMeta::new(Pdi(3), vec![row(255), row(d)]);
        let scalar = match meta.price_from_wire(id, price) {
            Ok(px) => px.raw().to_string(),
            Err(GridError::InvalidPrice) => "reject".into(),
            Err(GridError::Metadata(_)) => "trap".into(),
            _ => unreachable!(),
        };
        print!("{scalar} ");
        match meta.grid_quantities(id, price, size, trigger) {
            Ok(q) => println!(
                "{} {} {}",
                q.limit.raw(),
                q.lots.raw(),
                q.trigger.map_or(0, |x| x.raw())
            ),
            Err(e) => match e.rejection_tag() {
                Some(tag) => println!("{tag:x}"),
                None => println!("trap"),
            },
        }
    }
}
