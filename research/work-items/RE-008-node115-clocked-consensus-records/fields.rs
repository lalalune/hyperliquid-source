use std::collections::btree_map;
/// Sorted map kept as a ring while small and as a tree when large; written as pairs.
pub enum L1Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
/// Tree iterator whose step stays out of line, as btree_map::Iter::next does in the node,
/// where many callers share each instance.
pub struct Tree<'a, K, V>(btree_map::Iter<'a, K, V>);
impl<'a, K, V> Iterator for Tree<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline(never)]
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}

pub enum Iter<'a, K, V> {
    Ring(std::collections::vec_deque::Iter<'a, (K, V)>),
    Tree(Tree<'a, K, V>),
}
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Ring(it) => it.next().map(|(k, v)| (k, v)),
            Self::Tree(it) => it.next(),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Ring(it) => it.size_hint(),
            Self::Tree(it) => it.size_hint(),
        }
    }
}
impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        match self {
            Self::Ring(r) => Iter::Ring(r.iter()),
            Self::Tree(t) => Iter::Tree(Tree(t.iter())),
        }
    }
}
impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.iter())
    }
}

#[derive(Ord, PartialOrd, Eq, PartialEq)]
pub struct Peer([u8; 20]);
impl Serialize for Peer {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(base::records::hex(&mut [0u8; 42], &self.0, false))
    }
}
#[no_mangle]
pub fn latency(
    w: &mut base::records::Writer,
    values: L1Map<Peer, f64>,
) -> chrono::DateTime<chrono::Utc> {
    let now = chrono::Utc::now();
    w.write(now.naive_utc(), &row(now, values));
    now
}
macro_rules! clocked {
    ($name:ident, $record:ident, $ty:ty) => {
        pub type $record = $ty;
        #[no_mangle]
        pub fn $name(
            w: &mut base::records::Writer,
            value: $record,
        ) -> chrono::DateTime<chrono::Utc> {
            let now = chrono::Utc::now();
            w.write(now.naive_utc(), &row(now, value));
            now
        }
    };
}
#[derive(Serialize)]
pub struct Query {
    after_round: u64,
    until_block_hash: Digest,
}
pub struct Digest([u8; 32]);
impl Serialize for Digest {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(base::records::hex(&mut [0u8; 66], &self.0, false))
    }
}
type Label = &'static str;
clocked!(narrow, Narrow, (Stamp, Peer));
clocked!(wide, Wide, (Label, Digest, Query));
clocked!(left, Left, (Label, std::net::SocketAddr, Digest));
clocked!(right, Right, (Label, Peer, Query));
clocked!(medium, Medium, (Label, (Label, usize), (Label, usize)));
const _: () = {
    assert!(size_of::<Narrow>() == 32 && align_of::<Narrow>() == 4);
    assert!(size_of::<Wide>() == 88 && size_of::<Medium>() == 64);
    assert!(size_of::<Left>() == 80 && size_of::<Right>() == 80);
    assert!(size_of::<L1Map<Peer, f64>>() == 32 && size_of::<(Peer, f64)>() == 32);
};
