#[derive(Serialize)]
pub struct TokenId(HexId);
pub struct HexId([u8; 16]);
impl Serialize for HexId {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        impl_serde::serialize::serialize_raw(&mut [0; 34], &self.0, s)
    }
}

#[derive(Serialize)]
pub struct Tokens {
    token_id_to_token: RefMap<usize>,
    others: Vec<(String,usize)>,
    more: Vec<(u32,usize)>,
    many: Vec<(User,usize)>,
}
#[inline(never)]
fn save_ids(r: &Tokens, path: &str) -> anyhow::Result<()> {
    fu::write_value(r, path)
}

struct RefMap<T>(L1Map<TokenId, T>);
struct RefPair<'a, T>(&'a TokenId, &'a T);
impl<T: Serialize> Serialize for RefPair<'_, T> {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple;
        let mut t = match s.serialize_tuple(2) {
            Ok(t) => t,
            Err(e) => return Err(e),
        };
        t.serialize_element(self.0)?;
        t.serialize_element(self.1)?;
        t.end()
    }
}
struct RefIter<'a, T>(L1Iter<'a, TokenId, T>);
impl<'a, T> Iterator for RefIter<'a, T> {
    type Item = RefPair<'a, T>;
    #[inline(always)]
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next().map(|(k, v)| RefPair(k, v))
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match &self.0 {
            L1Iter::Small(i) => i.size_hint(),
            L1Iter::Large(i) => i.size_hint(),
        }
    }
}
impl<T: Serialize> Serialize for RefMap<T> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(RefIter(self.0.iter()))
    }
}

#[inline(never)]
fn next_tree<'a, K, V>(i: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
    i.next()
}

// Keep the buffered tuple writer externally callable by reference.
fn buffered() {
    use serde::ser::SerializeTuple;
    use fu::rmp_serde::{config::DefaultConfig, encode::Tuple};
    type Buffer<'a> = Tuple<'a, Vec<u8>, DefaultConfig>;
    black_box(<Buffer<'static> as SerializeTuple>::serialize_element::<usize> as fn(&mut Buffer<'static>, &usize) -> _);
}
