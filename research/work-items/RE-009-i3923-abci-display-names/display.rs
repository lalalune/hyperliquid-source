#[derive(Serialize)]
pub struct DisplayNames {
    user_to_display_name: RefMap<String>,
    keep: Vec<Visible>,
}
#[inline(never)]
fn save_names(r: &DisplayNames, path: &str) -> anyhow::Result<()> {
    fu::write_value(r, path)
}

struct RefMap<T>(L1Map<User, T>);
struct RefPair<'a, T>(&'a User, &'a T);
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
struct RefIter<'a, T>(L1Iter<'a, User, T>);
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

// Retain the String tuple methods for both serializer modes in the harness.
struct Visible(String);
impl Serialize for Visible {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple;
        black_box(
            <S::SerializeTuple as SerializeTuple>::serialize_element::<String>
                as fn(&mut S::SerializeTuple, &String) -> Result<(), S::Error>,
        );
        self.0.serialize(s)
    }
}

#[inline(never)]
fn next_tree<'a, K, V>(i: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
    i.next()
}
