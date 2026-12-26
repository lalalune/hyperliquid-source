/// The map iterator as a named type whose ring branch is `next().map(..)`.
pub enum MapRows<'a, K, V> {
    Ring(std::collections::vec_deque::Iter<'a, (K, V)>),
    Tree(std::collections::btree_map::Iter<'a, K, V>),
}

pub struct MapIter<'a, K, V>(MapRows<'a, K, V>);

impl<'a, K, V> Iterator for MapIter<'a, K, V> {
    type Item = (&'a K, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            MapRows::Ring(rows) => rows.next().map(|(k, v)| (k, v)),
            MapRows::Tree(rows) => rows.next(),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match &self.0 {
            MapRows::Ring(rows) => rows.size_hint(),
            MapRows::Tree(rows) => rows.size_hint(),
        }
    }
}

impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> MapIter<'_, K, V> {
        MapIter(match self {
            Self::Ring(rows) => MapRows::Ring(rows.iter()),
            Self::Tree(rows) => MapRows::Tree(rows.iter()),
        })
    }
}

