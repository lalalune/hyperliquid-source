use node115_fee_active_scaling::{
    FillClassification, FillHeader, FillMarket, FillPricing, FillProbe, PricingStop,
};
use std::io::{self, BufRead};
struct Empty;
impl FillProbe for Empty {
    fn entry(&mut self, _: u64) -> (u8, u64) {
        unreachable!()
    }
    fn linked(&mut self, _: u64) -> (u8, u64) {
        unreachable!()
    }
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut words = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let [base, quote, price, multiplier, store, value, size, wei, zero, len, count] =
            std::array::from_fn(|_| words.next().unwrap());
        let header = FillHeader {
            price,
            index: 1,
            multiplier,
        };
        let mut decimals = [[size as u8, wei as u8]; 5];
        decimals[0][1] = zero as u8;
        let values = [(0, 7), (1, value), (2, 3000000), (3, 4000000)];
        let pricing = FillPricing {
            quote_keys: &[1, 4, 7],
            base_keys: &[1, 2, 7],
            values: if store == 0 { &[] } else { &values },
            decimals: &decimals[..len as usize],
        };
        let table = [[0; 4], [base, quote, 0, 0]];
        let market = FillMarket {
            table: &table[..count as usize],
            fifth_keys: &[2],
            classification: FillClassification {
                sorted_keys: &[1],
                entries: &[],
                linked_count: 0,
            },
            factor: 0.5,
        };
        let raw = match pricing.price_fill(&header, market.table) {
            Ok(raw) => raw,
            Err(e) => {
                println!(
                    "{}",
                    match e {
                        PricingStop::Row(e) => format!("row {} {}", e.index, e.count),
                        PricingStop::MissingToken => "token".into(),
                        PricingStop::FallbackUnderflow => "underflow".into(),
                        PricingStop::FallbackPower => "power".into(),
                        PricingStop::ScalePower => "scale".into(),
                    }
                );
                continue;
            }
        };
        let pair = [[0u8; 296]; 2];
        let (amount, route) = market
            .prepare(&pair, 0, header.index, raw, &mut Empty)
            .unwrap();
        let route = route.unwrap();
        println!(
            "{raw} {} {} {} {}",
            amount.scaled,
            amount.credit,
            route.key,
            route.current.is_some() as u8
        );
    }
}
