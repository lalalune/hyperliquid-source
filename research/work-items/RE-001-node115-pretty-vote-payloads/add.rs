/// Fixed external tag for a layout probe.
pub trait Tagged: Serialize {
    /// Wire variant name.
    const TAG: &'static str;
}
#[inline(never)]
/// Serialize a tagged fixture with pretty indentation.
pub fn emit_tag<T: Tagged>(s: &mut Serializer<&mut Vec<u8>, PrettyFormatter>, val: T) {
    let _ = ser::Serializer::serialize_newtype_variant(s, "Event", 0, T::TAG, &val);
}

#[derive(Clone, Copy)]
enum Mode {
    E,
    N,
    T,
    M(u64),
}
#[inline(never)]
fn mode<S: ser::Serializer>(v: Mode, s: S) -> S::Ok {
    match v {
        Mode::E => s.serialize_unit_variant("Mode", 0, "e"),
        Mode::N => s.serialize_unit_variant("Mode", 1, "n"),
        Mode::T => s.serialize_unit_variant("Mode", 2, "t"),
        Mode::M(x) => s.serialize_newtype_variant("Mode", 3, "m", &x),
    }
    .unwrap_or_else(|_| panic!("fixture writer failed"))
}
#[derive(Clone, Copy)]
struct Window {
    n: u64,
    m: std::num::NonZeroU64,
}
#[inline(never)]
fn window<S: ser::Serializer>(v: Option<Window>, s: S) -> S::Ok {
    use ser::SerializeStruct;
    match v {
        None => s.serialize_none(),
        Some(w) => {
            let mut item = s
                .serialize_struct("Window", 2)
                .unwrap_or_else(|_| panic!("fixture writer failed"));
            item.serialize_field("n", &w.n)
                .unwrap_or_else(|_| panic!("fixture writer failed"));
            item.serialize_field("m", &w.m)
                .unwrap_or_else(|_| panic!("fixture writer failed"));
            item.end()
        }
    }
    .unwrap_or_else(|_| panic!("fixture writer failed"))
}
macro_rules! row {
    ($name:ident,$tag:literal,$ty:ty,$f:ident) => {
        /// Two-word probe fixture.
        pub struct $name($ty);
        impl Serialize for $name {
            #[inline(always)]
            fn serialize<S: ser::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
                Ok($f(self.0, s))
            }
        }
        impl Tagged for $name {
            const TAG: &'static str = $tag;
        }
    };
}
row!(Qqq, "qqq", Option<Window>, window);
row!(Kkk, "kkk", Mode, mode);
row!(Mmm, "mmm", Mode, mode);

/// A sorted set carried by the l arm.
pub struct Set(pub std::collections::BTreeSet<u32>);
#[inline(never)]
fn write_set<S: ser::Serializer>(s: S, val: &Set) -> S::Ok {
    s.collect_seq(val.0.iter())
        .unwrap_or_else(|_| panic!("fixture writer failed"))
}
impl Serialize for Set {
    #[inline(always)]
    fn serialize<S: ser::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        Ok(write_set(s, self))
    }
}
impl Tagged for Set {
    const TAG: &'static str = "l";
}
/// A borrowed payload.
#[inline(never)]
pub fn emit_ref<T: Tagged>(
    s: &mut Serializer<&mut Vec<u8>, PrettyFormatter>,
    val: &T,
) -> Result<()> {
    ser::Serializer::serialize_newtype_variant(s, "Event", 0, T::TAG, val)
}
/// Check both forms of the optional window and all mode selectors.
#[cfg(debug_assertions)]
pub fn sample_tags() -> Vec<Vec<u8>> {
    fn encode<T: Tagged>(item: T) -> Vec<u8> {
        let mut bytes = Vec::new();
        emit_tag(&mut Serializer::pretty(&mut bytes), item);
        bytes
    }
    let mut out = std::vec![
        encode(Qqq(None)),
        encode(Qqq(Some(Window {
            n: 0,
            m: std::num::NonZeroU64::MAX,
        }))),
    ];
    for mode in [Mode::E, Mode::N, Mode::T, Mode::M(u64::MAX)] {
        out.push(encode(Kkk(mode)));
        out.push(encode(Mmm(mode)));
    }
    out
}
