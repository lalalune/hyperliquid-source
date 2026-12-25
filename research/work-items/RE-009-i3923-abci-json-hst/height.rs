enum HeightStore<K, V> { Small(VecDeque<(K, V)>), Large(Tree<K, V>) }
pub struct HeightMap<K, V> { store: HeightStore<K, V> }

impl<K, V> Default for HeightMap<K, V> { fn default() -> Self { Self { store: HeightStore::Small(VecDeque::new()) } } }
impl<K: Ord, V> HeightMap<K, V> {
    /// Rows of 272 bytes and more keep a ring only when empty.
    const RING_ROWS: usize = if std::mem::size_of::<(K, V)>() >= 272 { 0 } else { 64 };

    /// Sort rows by key and reject duplicates.
    pub fn from_unique_rows(mut rows: Vec<(K, V)>) -> Option<Self> {
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        if rows.windows(2).any(|w| w[0].0 == w[1].0) {
            return None;
        }
        Some(Self::from_sorted_rows(rows))
    }

    fn from_sorted_rows(rows: Vec<(K, V)>) -> Self {
        if rows.len() > Self::RING_ROWS {
            Self { store: HeightStore::Large(Tree(std::mem::ManuallyDrop::new(rows.into_iter().collect()))) }
        } else {
            let mut ring = VecDeque::from(rows);
            ring.shrink_to_fit();
            Self { store: HeightStore::Small(ring) }
        }
    }
}

impl<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>> Deserialize<'de> for HeightMap<K, V> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Rows<K, V>(PhantomData<(K, V)>);
        impl<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>> Visitor<'de> for Rows<K, V> {
            type Value = HeightMap<K, V>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a map or a sequence of tuples")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<HeightMap<K, V>, A::Error> {
                let mut rows = Vec::with_capacity(cautious::<(K, V)>(a.size_hint()));
                while let Some(row) = a.next_element::<(K, V)>()? { rows.push(row); }
                HeightMap::from_unique_rows(rows).ok_or_else(|| de::Error::custom("duplicate key"))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<HeightMap<K, V>, A::Error> {
                let mut rows = Vec::with_capacity(cautious::<(K, V)>(a.size_hint()));
                while let Some(row) = a.next_entry::<K, V>()? { rows.push(row); }
                HeightMap::from_unique_rows(rows).ok_or_else(|| de::Error::custom("duplicate key"))
            }
        }
        if d.is_human_readable() { d.deserialize_any(Rows(PhantomData)) } else { d.deserialize_seq(Rows(PhantomData)) }
    }
}

#[repr(transparent)]
struct Tree<K,V>(std::mem::ManuallyDrop<BTreeMap<K,V>>);
impl<K,V> Drop for Tree<K,V> {
    fn drop(&mut self) {
        // This field is initialized by from_sorted_rows and only dropped here.
        unsafe { std::mem::ManuallyDrop::drop(&mut self.0) }
    }
}
