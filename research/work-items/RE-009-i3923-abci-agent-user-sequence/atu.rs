#[repr(C)]
pub struct Row(u64, User, User);
pub struct Agents(Vec<Row>, [u64; 6]);
fn pair(r: &Row) -> Entry<'_> {
    Entry(&r.1, &r.2)
}
pub struct Entries<'a>(std::slice::Iter<'a, Row>);
impl<'a> Iterator for Entries<'a> {
    type Item = Entry<'a>;
    #[inline(always)]
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next().map(pair)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}
impl<'a> IntoIterator for &'a Agents {
    type Item = Entry<'a>;
    type IntoIter = Entries<'a>;
    fn into_iter(self) -> Self::IntoIter {
        Entries(self.0.iter())
    }
}
impl Serialize for Agents {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self)
    }
}

pub struct Extra0(Vec<Row>);
impl Serialize for Extra0 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.iter().map(|r| Entry(&r.2, &r.0)))
    }
}

pub struct Extra1(Vec<Row>);
impl Serialize for Extra1 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.iter().map(|r| Entry(&r.2, &r.1.0)))
    }
}

pub struct Entry<'a, T = User>(&'a User, &'a T);
impl<T: Serialize> Serialize for Entry<'_, T> {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple;
        let mut tuple = match s.serialize_tuple(2) {
            Ok(t) => t,
            Err(e) => return Err(e),
        };
        tuple.serialize_element(self.0)?;
        tuple.serialize_element(self.1)?;
        tuple.end()
    }
}

#[derive(Serialize)]
pub struct Tracker { agent_to_user: Agents, users: Extra0, other: Extra1 }
#[inline(never)]
fn save_users(g: &Tracker, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}
