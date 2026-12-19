#[derive(Serialize)]
#[allow(non_snake_case)]
pub struct Ust {
    #[serde(skip_serializing_if="zero")] ln: u64,
    #[serde(skip_serializing_if="zero")] R: u64,
    #[serde(skip_serializing_if="zero")] C: i64,
    #[serde(skip_serializing_if="zero")] P: i64,
    #[serde(skip_serializing_if="zero")] t: Time,
    #[serde(skip_serializing_if="zero")] no: u64,
    #[serde(skip_serializing_if="zero")] f: bool,
    #[serde(skip_serializing_if="zero")] r: u64,
    #[serde(skip_serializing_if="zero")] a: Abstraction,
    #[serde(skip_serializing_if="zero")] s: Option<bool>,
}
#[derive(Serialize, PartialEq)]
struct Time([u32; 3]);
impl Default for Time {
    fn default() -> Self { Self([0xf6401a,0,0]) }
}
#[derive(Serialize, PartialEq, Default)]
enum Abstraction {
    #[default]
    #[serde(rename="d")] Default,
    #[serde(rename="disabled")] Disabled,
    #[serde(rename="z")] Zero,
    #[serde(rename="u")] UnifiedAccount,
    #[serde(rename="p")] PortfolioMargin,
}
fn zero<T: PartialEq + Default>(v: &T) -> bool { *v==T::default() }
#[repr(C)]
pub struct Row(u64, Ust, User);
pub struct States(Vec<Row>, [u64; 6]);
fn pair(r: &Row) -> Entry<'_> {
    Entry(&r.2, &r.1)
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
impl<'a> IntoIterator for &'a States {
    type Item = Entry<'a>;
    type IntoIter = Entries<'a>;
    fn into_iter(self) -> Self::IntoIter {
        Entries(self.0.iter())
    }
}
impl Serialize for States {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self)
    }
}

pub struct Extra0(Vec<Row>);
impl Serialize for Extra0 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.iter().map(|r| Entry(&r.2, &r.1.ln)))
    }
}

pub struct Extra1(Vec<Row>);
impl Serialize for Extra1 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.iter().map(|r| Entry(&r.2, &r.1.C)))
    }
}

pub struct Entry<'a, T = Ust>(&'a User, &'a T);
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
pub struct Tracker { ust: States, users: Extra0, other: Extra1 }
#[inline(never)]
fn save_users(g: &Tracker, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}
