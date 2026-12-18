#[derive(Serialize)]
pub struct PriorityGasPaid {
    #[serde(skip_serializing_if = "zero")]
    w: u64,
    #[serde(skip_serializing_if = "zero")]
    u: u64,
    #[serde(rename = "C", skip_serializing_if = "zero")]
    c: i64,
    #[serde(rename = "P", skip_serializing_if = "zero")]
    p: i64,
}
fn zero<T: Default + PartialEq>(a: &T) -> bool {
    *a == T::default()
}
pub struct User([u8; 20]);
impl Serialize for User {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        impl_serde::serialize::serialize_raw(&mut [0; 42], &self.0, s)
    }
}
#[repr(C)]
pub struct Row(PriorityGasPaid, u64, User);
pub struct Paid(Vec<Row>, [u64; 6]);
fn pair(r: &Row) -> Entry<'_> {
    Entry(&r.2, &r.0)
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
impl<'a> IntoIterator for &'a Paid {
    type Item = Entry<'a>;
    type IntoIter = Entries<'a>;
    fn into_iter(self) -> Self::IntoIter {
        Entries(self.0.iter())
    }
}
impl Serialize for Paid {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self)
    }
}

pub struct Extra0(Vec<Row>);
impl Serialize for Extra0 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.iter().map(|r| Entry(&r.2, &r.0.w)))
    }
}

pub struct Extra1(Vec<Row>);
impl Serialize for Extra1 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.iter().map(|r| Entry(&r.2, &r.0.p)))
    }
}

pub struct Entry<'a, T = PriorityGasPaid>(&'a User, &'a T);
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
