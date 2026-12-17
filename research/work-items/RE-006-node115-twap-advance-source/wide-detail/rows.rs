use node115_twap_advance::{
    Moment,
    detail::{Request, wide::Spot},
};
use std::{
    collections::BTreeMap,
    io::{self, BufRead},
};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let (name, fields) = line.split_once(' ').unwrap();
        let v: Vec<u64> = fields
            .split_whitespace()
            .map(|n| n.parse().unwrap())
            .collect();
        let s = Spot {
            pairs: &[[0, 1]; 2],
            decimals: &[[v[0] as u8, 0], [255, v[1] as u8]],
            links: &BTreeMap::from([(0, v[2])]),
            sides: &BTreeMap::from([(v[2], [v[3], v[4]])]),
        };
        let r = Request {
            asset: v[5],
            total: v[6],
            price: v[7],
            duration: f64::from_bits(v[8]),
            flags: [1, 2, 3],
            user: [4; 20],
            id: 7,
            time: [0; 3],
            due: Moment::new(1, 0, 0).unwrap(),
        };
        let d = s.describe(&r, 44, v[9], v[10]).unwrap();
        let mut input = [0u8; 64];
        for (i, x) in [r.asset, r.total, v[8], r.price, 0, 44, v[9], v[10]]
            .into_iter()
            .enumerate()
        {
            input[i * 8..i * 8 + 8].copy_from_slice(&x.to_le_bytes());
        }
        let decimals = s
            .decimals
            .iter()
            .map(|a| spot::Decimals {
                field_48: a[0],
                field_49: a[1],
            })
            .collect::<Vec<_>>();
        let q = spot::side_two_scalars(&input, s.pairs, &decimals).unwrap();
        assert_eq!(
            (d.total, d.price, d.minutes, d.filled, d.value),
            (
                q.amount,
                q.price,
                q.interval,
                q.additional_amount,
                q.fixed_eight
            )
        );
        let mut record = [0u8; 64];
        record[..2].copy_from_slice(&418u16.to_le_bytes());
        record[24..32].copy_from_slice(&r.asset.to_le_bytes());
        let links = spot::AssetLinks {
            token: Some([0, v[2]]),
            sides: Some([v[2], v[3], v[4]]),
        };
        assert_eq!(
            spot::batch_asset_key(&record, s.pairs, links)
                .unwrap()
                .unwrap(),
            name
        );
        assert_eq!(d.name, name.as_bytes());
        assert_eq!(
            (d.marker, d.millis, d.flags, d.user, d.price.is_some()),
            (2, 44, [3, 1, 2], [4; 20], r.price != 0)
        );
        assert_eq!(
            [
                d.total.to_bits(),
                d.price.unwrap_or_default().to_bits(),
                d.minutes,
                d.filled.to_bits(),
                d.value.to_bits()
            ],
            v[11..],
            "{line}"
        );
    }
}
