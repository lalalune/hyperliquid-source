use gate::{Order, Status};
use node115_assets::{
    Ntl, Pdi, PerpAsset, PerpAssetMeta, PerpMeta, Px, Side, Sz,
    perp_notional::{NotionalError, NotionalInputs},
};
use std::io::BufRead;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

static CALLS: AtomicUsize = AtomicUsize::new(0);

#[unsafe(no_mangle)]
pub fn tier(cap: &u64, owner: &Option<[u8; 20]>, asset: usize, factor: u64) -> u64 {
    assert_eq!(asset, 40000);
    assert_eq!(factor, 10);
    assert_eq!(*owner, Some(std::array::from_fn(|i| i as u8)));
    CALLS.fetch_add(1, Relaxed);
    *cap
}

fn main() {
    assert_eq!(std::mem::size_of::<Result<(), Status>>(), 112);
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace().map(|f| f.parse::<u64>().unwrap());
        let mut n = || fields.next().unwrap();
        let d = n();
        let cap = n();
        let inputs = if d == 255 {
            NotionalInputs {
                worst: Px(n()),
                effective: Px(n()),
                lots: Sz(n()),
            }
        } else {
            let meta = PerpMeta::new(
                Pdi(4),
                vec![PerpAssetMeta {
                    name: String::new(),
                    sz_decimals: d as u8,
                    max_leverage: 1,
                }],
            );
            let asset = PerpAsset(40000);
            let q = meta.grid_quantities(asset, n(), n(), Some(n())).unwrap();
            let oracle = Px(n());
            let market = match n() {
                0 => Some(Side::Bid),
                1 => Some(Side::Ask),
                _ => None,
            };
            match meta.notional_inputs(asset, q, oracle, market) {
                Err(NotionalError::InvalidTrigger) => {
                    println!("trigger");
                    continue;
                }
                Ok(None) => {
                    println!("skip");
                    continue;
                }
                Ok(Some(input)) => input,
                _ => unreachable!(),
            }
        };
        let row = Order {
            worst: inputs.worst.raw(),
            effective: inputs.effective.raw(),
            asset: 40000,
            lots: inputs.lots.raw(),
            factor: 10,
            owner: std::array::from_fn(|i| i as u8),
        };
        let native = match gate::gate(&cap, &row) {
            Ok(()) => Ok(()),
            Err(Status::Tier(value)) => Err(NotionalError::TierLimit(value)),
            Err(Status::Overflow) => Err(NotionalError::ExcessExposure),
            _ => unreachable!(),
        };
        let mut calls = 0;
        let portable = inputs.check(|| {
            calls += 1;
            Ntl(cap)
        });
        assert_eq!(native, portable);
        assert_eq!(calls, CALLS.swap(0, Relaxed));
        let result = match native {
            Ok(()) => "1a2".to_owned(),
            Err(NotionalError::TierLimit(value)) => format!("6c {:016x}", value.to_bits()),
            Err(NotionalError::ExcessExposure) => "6d".to_owned(),
            _ => unreachable!(),
        };
        println!(
            "{} {} {} {calls} {result}",
            row.worst, row.effective, row.lots
        );
    }
}
