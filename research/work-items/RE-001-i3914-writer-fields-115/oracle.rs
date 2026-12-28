// RE-001 #3914. TT tracker payload writer for pretty JSON, node #115.
#[derive(Debug, serde::Serialize)]
struct Change {
    m: Option<Mode>,
    n: Option<u64>,
    r: Option<String>,
    k: Option<bool>,
    c: Option<bool>,
}

type Object<'a, 'b, 'c> =
    serde_json::ser::Compound<'a, &'b mut Vec<u8>, serde_json::ser::PrettyFormatter<'c>>;
type Pretty<'a, 'b> = serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'b>>;

// The initial variant is Map for this record. Retain serde_json's error path
// if the compound ever changes variant between field writes.
#[inline(always)]
fn split<'a, 'b, 'c, T: serde::Serialize>(
    initial: std::mem::Discriminant<Object<'a, 'b, 'c>>,
    st: &mut Object<'a, 'b, 'c>,
    key: &'static str,
    v: &T,
) -> serde_json::Result<()> {
    use serde::ser::{SerializeMap, SerializeStruct};
    if std::mem::discriminant(st) == initial {
        key_call(st, key);
        st.serialize_value(v)
    } else {
        st.serialize_field(key, v)
    }
}

#[inline(never)]
fn change_pretty(v: &Change, w: &mut Pretty<'_, '_>) -> serde_json::Result<()> {
    use serde::ser::{SerializeStruct, Serializer};
    let mut state = w.serialize_struct("Change", 5)?;
    let initial = std::mem::discriminant(&state);
    split(initial, &mut state, "m", &v.m)?;
    number(&mut state, "n", v.n);
    split(initial, &mut state, "r", &v.r)?;
    boolean(&mut state, "k", &v.k)?;
    if std::mem::discriminant(&state) == initial {
        boolean(&mut state, "c", &v.c)?;
    } else {
        state.serialize_field("c", &v.c)?;
    }
    finish(state);
    Ok(())
}

#[derive(Debug)]
enum Mode {
    E,
    A,
    D,
}
impl serde::Serialize for Mode {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Mode::E => s.serialize_unit_variant("Mode", 0, "e"),
            Mode::A => s.serialize_unit_variant("Mode", 1, "a"),
            Mode::D => s.serialize_unit_variant("Mode", 2, "d"),
        }
    }
}
#[inline(never)]
fn key_call(st: &mut Object<'_, '_, '_>, key: &str) {
    serde::ser::SerializeMap::serialize_key(st, key).unwrap();
}
#[inline(never)]
fn finish(st: Object<'_, '_, '_>) {
    serde::ser::SerializeStruct::end(st).unwrap();
}

#[inline(never)]
fn number(st: &mut Object<'_, '_, '_>, key: &str, v: Option<u64>) {
    key_call(st, key);
    serde::ser::SerializeMap::serialize_value(st, &v).unwrap();
}

#[inline(never)]
fn boolean(st: &mut Object<'_, '_, '_>, key: &str, v: &Option<bool>) -> serde_json::Result<()> {
    key_call(st, key);
    serde::ser::SerializeMap::serialize_value(st, v)
}

// Keep the public argument conventions even for one-byte constant keys.
fn expose() {
    std::hint::black_box(key_call as fn(&mut _, &str));
    std::hint::black_box(boolean as fn(&mut _, &str, &Option<bool>) -> serde_json::Result<()>);
    std::hint::black_box(number as fn(&mut _, &str, Option<u64>));
}
