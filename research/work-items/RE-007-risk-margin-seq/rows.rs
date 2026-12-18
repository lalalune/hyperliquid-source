// SPDX-License-Identifier: MIT
enum Rows<'a> {
    Small(std::collections::vec_deque::Iter<'a, (u32, MarginTable)>),
    Large(std::collections::btree_map::Iter<'a, u32, MarginTable>),
}
impl<'a> Iterator for Rows<'a> {
    type Item = (&'a u32, &'a MarginTable);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(it) => it.next().map(|(k, v)| (k, v)),
            Self::Large(it) => it.next(),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Small(it) => it.size_hint(),
            Self::Large(it) => it.size_hint(),
        }
    }
}
struct Tables(L1Map<u32, MarginTable>);
impl serde::Serialize for Tables {
    fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        ser.collect_seq(match &self.0 {
            L1Map::Small(v) => Rows::Small(v.iter()),
            L1Map::Large(m) => Rows::Large(m.iter()),
        })
    }
}
