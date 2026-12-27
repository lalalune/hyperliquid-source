//! Rows of an exchange's markets: name without the prefix of the exchange, price text and the size fields
//! (#115 0x3db7110, the collector; the mapped iterator 0x37c20f0 is modelled, not claimed).
#![allow(dead_code)]
#[cfg(not(test))]
mod jem;
use std::hint::black_box;
pub struct Market { pub name: String, pub lot: u32, pub decimals: u8, pub flag: u8 }
const _: [(); 32] = [(); size_of::<Market>()];
#[repr(C)]
pub struct Exchange { pub head: [u64; 10], pub index: u64 }
#[repr(C)]
pub struct Prices { pub head: u64, pub rows: Vec<[u64; 4]>, pub mid: [u64; 6], pub index: u64, pub gap: [u64; 30], pub px: Vec<[f64; 12]> }
#[repr(u16)]
pub enum Fault { First = 0, Name(String) = 70, Pair(String, String) = 90, Boxed(Box<dyn std::fmt::Debug + Send>) = 61, NoName(u32, u8, u8) = 342, Misc([u128; 6]) = 417 }
const _: [(); 0x70] = [(); size_of::<Fault>()];
pub struct Row(pub String, pub String, pub u32, pub u8, pub u8);
const _: [(); 56] = [(); size_of::<Row>()];

pub mod rows {
    use super::*;
    #[inline(never)]
    pub fn rows(markets: &[Market], exchange: &Exchange, prices: &Prices, prefix: &String, tag: &u64) -> Result<Vec<Row>, Fault> {
        markets
            .iter()
            .enumerate()
            .map(|(i, m)| {
                let id = exchange.index * 10_000 + i as u64;
                let px = prices.px[(id % 10_000) as usize][4];
                let decimals = prices.rows.get(i).filter(|_| id / 10_000 == prices.index).unwrap()[3] as u8;
                let px = px / 10f64.powi(6 - decimals as i32);
                let name = m.name.strip_prefix(prefix.as_str()).ok_or(Fault::NoName(m.lot, m.decimals, m.flag))?;
                Ok(Row(format!("{}{}", tag, name), px.to_string(), m.lot, m.decimals, m.flag))
            })
            .collect()
    }
}
/// Build device: other users of the row type, of its drop and of the growth step.
pub mod users {
    use super::*;
    #[inline(never)]
    pub fn push(v: &mut Vec<Row>, r: Row, w: &mut Vec<[u64; 3]>, b: &mut Vec<u8>, n: usize) { v.push(r); w.reserve(n); b.reserve(n + 1); }
    #[inline(never)]
    pub fn cut(v: &mut Vec<Row>, n: usize) -> Option<Row> { v.truncate(n); v.pop() }
    #[inline(never)]
    pub fn all(v: Vec<Row>) { black_box(&v); }
    #[inline(never)]
    pub fn one(r: Row) { black_box(&r); }
    #[inline(never)]
    pub fn err(r: Fault) { black_box(&r); }
}
#[unsafe(no_mangle)]
pub fn anchor() {
    black_box(rows::rows as fn(_, _, _, _, _) -> _);
    black_box(users::push as fn(_, _, _, _, _));
    black_box(users::cut as fn(_, _) -> _);
    black_box(users::all as fn(_));
    black_box(users::one as fn(_));
    black_box(users::err as fn(_));
}

#[cfg(test)]
mod tests {
    use super::*;
    fn market(name: &str, lot: u32) -> Market { Market { name: name.to_owned(), lot, decimals: 2, flag: 1 } }
    fn prices(n: usize, px: f64) -> Prices {
        Prices { head: 0, rows: vec![[0, 0, 0, 2]; n], mid: [0; 6], index: 3, gap: [0; 30], px: vec![[px; 12]; n] }
    }
    const DEX: Exchange = Exchange { head: [0; 10], index: 3 };
    #[test]
    fn rows_keep_order_and_grow() {
        for n in [0, 1, 4, 5, 9] {
            let markets: Vec<_> = (0..n).map(|i| market(&format!("dex:M{i}"), i as u32)).collect();
            let rows = rows::rows(&markets, &DEX, &prices(n, 25_000.0), &"dex:".to_owned(), &7).ok().unwrap();
            assert_eq!(rows.len(), n);
            for (i, r) in rows.iter().enumerate() {
                assert_eq!((r.0.as_str(), r.1.as_str(), r.2, r.3, r.4), (format!("7M{i}").as_str(), "2.5", i as u32, 2, 1));
            }
        }
    }
    #[test]
    fn a_name_without_the_prefix_ends_the_collection() {
        let markets = [market("dex:A", 1), market("other", 9), market("dex:B", 2)];
        match rows::rows(&markets, &DEX, &prices(3, 1.0), &"dex:".to_owned(), &7) {
            Err(Fault::NoName(lot, decimals, flag)) => assert_eq!((lot, decimals, flag), (9, 2, 1)),
            _ => panic!("the second market has no prefix"),
        }
    }
}
