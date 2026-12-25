//! 0x2c69d40, 0x55f6790 and 0x55f5e90: a map from asset name to decimal text becomes a map from asset number to f64.
use base::L1Map;
use ext::{Error, Exchange, Unvalidated};
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Text = Unvalidated<String>;
type Texts = Unvalidated<L1Map<Text, Text>>;
type Values = L1Map<usize, f64>;

pub mod names {
    use clearing::Dexes;
    use ext::{asset_by_name, Error, Exchange};
    /// The asset number of a coin of the first dex.
    pub fn asset_of<A>(name: &String, exchange: &Exchange<A>) -> Result<usize, Error> {
        let _keep = String::new();
        let meta = &exchange.dexes.main_dex().meta;
        asset_by_name(name, meta)
    }
}
pub mod values {
    use super::*;
    use super::names::asset_of;
    use ext::decimal;
    #[inline(never)]
    pub fn asset_values<A>(exchange: &Exchange<A>, texts: Texts) -> Result<Values, Error> {
        let mut out = L1Map::default();
        for (name, text) in texts.at_most(10_000)? {
            out.insert(asset_of(name.short_ref()?, exchange)?, decimal(text.short_ref()?)?);
        }
        Ok(out)
    }
}
/// Further users of the map's iterator.
#[inline(never)]
pub fn walk<K, V>(rows: L1Map<K, V>) {
    for row in rows {
        std::hint::black_box(&row);
    }
}
#[inline(never)]
pub fn first<K, V>(rows: L1Map<K, V>) {
    let mut rows = rows.into_iter();
    std::hint::black_box(rows.next().is_some());
    std::hint::black_box(&mut rows);
}
/// The functions are reached through pointers, so that their signatures stay as they are.
fn main() {
    ext::keep(values::asset_values::<()> as fn(&Exchange<()>, Texts) -> Result<Values, Error>);
    ext::keep(values::asset_values::<[u8; 0xb70]> as fn(&Exchange<[u8; 0xb70]>, Texts) -> Result<Values, Error>);
    ext::keep([walk::<Text, Text> as fn(L1Map<Text, Text>), first]);
    ext::keep([walk::<usize, f64> as fn(Values), first]);
}
