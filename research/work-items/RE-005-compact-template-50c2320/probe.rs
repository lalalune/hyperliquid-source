//! Compact template writer in the locked RE-010 indented harness.
use node115_alt_trading_action_serialize::{Action, Keyed};
use serde::Serialize;
use std::{fs::File, hint::black_box, io::BufWriter};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn pretty(a: &Action) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec(a)
}
struct Displayed<'a>(&'a u64);
impl Serialize for Displayed<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self.0)
    }
}
fn displayed(value: &u64) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec(&Displayed(value))
}
fn keyed(maps: &Keyed, file: File) -> serde_json::Result<Vec<u8>> {
    serde_json::to_writer(BufWriter::new(file), maps)?;
    serde_json::to_vec(maps)
}
fn keys(maps: &Keyed) -> Vec<u64> {
    maps.3.keys().map(|key| key.0).collect()
}
fn main() {
    black_box(words as fn(&mut _, _));
    black_box(template as fn(&_, &mut _) -> _);
    black_box(named_field::<Text> as fn(&mut _, &'static str, &_) -> _);
    black_box(named_field::<(Text, Text)> as fn(&mut _, &'static str, &_) -> _);
    black_box(pretty as fn(&_) -> _);
    black_box(displayed as fn(&_) -> _);
    black_box(keyed as fn(&_, _) -> _);
    black_box(keys as fn(&_) -> _);
}
use serde::ser::{SerializeStruct, SerializeTuple};
type Compound<'a, 'b> =
    serde_json::ser::Compound<'a, &'b mut Vec<u8>, serde_json::ser::CompactFormatter>;
struct SideNames(
    node115_alt_trading_action_serialize::types::Text,
    node115_alt_trading_action_serialize::types::Text,
);
impl Serialize for SideNames {
    #[inline]
    fn serialize<S: serde::Serializer>(&self, writer: S) -> Result<S::Ok, S::Error> {
        let mut pair = writer.serialize_tuple(2)?;
        pair.serialize_element(&self.0)?;
        pair.serialize_element(&self.1)?;
        pair.end()
    }
}
#[inline(never)]
fn side_names(writer: &mut Compound<'_, '_>, names: &SideNames) -> serde_json::Result<()> {
    writer.serialize_field("sideNames", names)
}
#[inline(never)]
fn named_field<T: Serialize>(
    c: &mut Compound<'_, '_>,
    key: &'static str,
    value: &T,
) -> serde_json::Result<()> {
    c.serialize_field(key, value)
}
fn words(v: &mut Vec<u64>, size: usize) {
    v.reserve(size)
}
use node115_alt_trading_action_serialize::{
    outcome::HintKind,
    types::{L1Map, Text},
};
enum Role {
    StandaloneOutcome { side_names: SideNames },
    Question,
    QuestionOutcome { parent: Text },
}
struct Hints(L1Map<Text, HintKind>);
impl Serialize for Hints {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, writer: S) -> Result<S::Ok, S::Error> {
        writer.collect_seq(self.0.iter())
    }
}
struct Template {
    id: Text,
    role: Role,
    name_and_description: (Text, Text),
    keyword_to_hint: Hints,
}

use serde_json::ser::State;
type Target<'a> = serde_json::Serializer<&'a mut Vec<u8>>;
#[inline(always)]
fn variant<'a, 'b>(s: &'a mut Target<'b>, tag: &str) -> serde_json::Result<Compound<'a, 'b>> {
    s.punctuation(b'{');
    s.quoted(tag);
    s.punctuation(b':');
    s.punctuation(b'{');
    Ok(Compound::Map {
        ser: s,
        state: State::First,
    })
}
#[inline(never)]
fn template(v: &Template, s: &mut Target<'_>) -> serde_json::Result<()> {
    let mut fields = begin(s)?;
    fields.text_field("id", &v.id.0)?;
    role_field(&mut fields, &v.role)?;
    named_field(&mut fields, "nameAndDescription", &v.name_and_description)?;
    fields.finish_hint("keywordToHint", &v.keyword_to_hint)?;
    if let Compound::Map { ser, .. } = fields {
        ser.punctuation(b'}');
    }
    Ok(())
}

#[inline(always)]
fn begin<'a, 'b>(s: &'a mut Target<'b>) -> serde_json::Result<Compound<'a, 'b>> {
    s.punctuation(b'{');
    Ok(Compound::Map {
        ser: s,
        state: State::First,
    })
}

#[inline(always)]
fn role(role: &Role, s: &mut Target<'_>) -> serde_json::Result<()> {
    match role {
        Role::Question => s.quoted("question"),
        Role::StandaloneOutcome { side_names: names } => {
            let mut inner = variant(s, "standaloneOutcome")?;
            side_names(&mut inner, names)?;
            inner.close_variant()?;
        }
        Role::QuestionOutcome { parent } => {
            let mut inner = s.parent("questionOutcome", "parent")?;
            if let Compound::Map { ser, .. } = &mut inner {
                ser.quoted(&parent.0);
            }
            inner.close_variant()?;
        }
    }
    Ok(())
}

#[inline(always)]
fn role_field(fields: &mut Compound<'_, '_>, value: &Role) -> serde_json::Result<()> {
    if let Compound::Map { ser, state } = fields {
        let s = &mut **ser;
        s.punctuation(b',');
        *state = State::Rest;
        s.quoted("role");
        s.punctuation(b':');
        role(value, s)?;
    }
    Ok(())
}
