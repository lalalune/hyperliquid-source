struct Ordered<K, V>(indexmap::IndexMap<K, V>);

impl<K: Serialize, V: Serialize> Serialize for Ordered<K, V> {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(&self.0)
    }
}

#[derive(Serialize)]
pub struct Indexed {
    perp_to_funding_multiplier: Ordered<usize, f64>,
    override_impact_usd: Ordered<usize, u64>,
    dtl: Ordered<User, String>,
}

#[inline(never)]
fn save_indexed(r: &Indexed, path: &str) -> anyhow::Result<()> {
    fu::write_value(r, path)
}
