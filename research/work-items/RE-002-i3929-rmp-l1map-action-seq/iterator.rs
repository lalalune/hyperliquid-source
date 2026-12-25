/// Iterator over either representation of a map: one enum, matched inside next().
pub enum In<'a, K, V> {
    Ring(std::collections::vec_deque::Iter<'a, (K, V)>),
    Tree(std::collections::btree_map::Iter<'a, K, V>),
}

pub struct It<'a, K, V>(In<'a, K, V>);

impl<'a, K, V> Iterator for It<'a, K, V> {
    type Item = (&'a K, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            In::Ring(rows) => match rows.next() {
                Some((key, value)) => Some((key, value)),
                None => None,
            },
            In::Tree(rows) => rows.next(),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match &self.0 {
            In::Ring(rows) => rows.size_hint(),
            In::Tree(rows) => rows.size_hint(),
        }
    }
}

impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> It<'_, K, V> {
        It(match self {
            Self::Ring(rows) => In::Ring(rows.iter()),
            Self::Tree(rows) => In::Tree(rows.iter()),
        })
    }
}
