#![forbid(unsafe_code)]
use serde::{ser::SerializeMap, Serialize};
use std::collections::BTreeSet;
type Writer<'a> = serde_json::Serializer<&'a mut Vec<u8>>;
#[inline(never)]
pub fn extend(v: &mut Vec<u64>, slice: &[u64]) {
    v.extend_from_slice(slice)
}
#[inline(never)]
pub fn entry<T: Serialize>(writer: &mut Writer<'_>, key: &str, v: &T) -> serde_json::Result<()> {
    let mut m = serde::Serializer::serialize_map(writer, None)?;
    m.serialize_entry(key, v)?;
    SerializeMap::end(m)
}
#[derive(Default)]
pub struct Scale(pub f64);
impl Scale {
    #[inline(always)]
    pub fn is_default(&self) -> bool {
        let bits = self.0.to_bits();
        let mask = 1 << 63;
        let ordered = std::hint::select_unpredictable(bits & mask == 0, bits | mask, !bits);
        ordered == mask
    }
}
impl Serialize for Scale {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&self.0)
    }
}
pub mod wire {
    #[inline(never)]
    pub fn fields<T: serde::Serialize>(
        writer: &mut super::Writer,
        k: &'static str,
        vs: &[T; 4],
    ) -> serde_json::Result<()> {
        use serde::ser::SerializeStruct;
        let mut m = serde::Serializer::serialize_struct(writer, "Fields", 4)?;
        m.serialize_field(k, &vs[0])?;
        m.serialize_field(k, &vs[1])?;
        m.serialize_field(k, &vs[2])?;
        m.serialize_field(k, &vs[3])?;
        SerializeStruct::end(m)
    }
    use super::*;
    #[derive(Serialize, Default)]
    #[serde(rename_all = "camelCase")]
    pub struct Outcome {
        pub outcome: OutcomeId,
        pub name: String,
        pub description: String,
        pub side_specs: [Side; 2],
        pub quote_token: Token,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub venue: Option<String>,
        #[serde(skip_serializing_if = "Scale::is_default")]
        pub deployer_fee_scale: Scale,
    }

    #[derive(Default)]
    #[repr(C)]
    pub struct Spec {
        pub name: String,
        pub description: String,
        pub side_specs: [Side; 2],
        pub quote_token: Token,
        pub venue: Option<String>,
        pub outcome: OutcomeId,
        pub deployer_fee_scale: Scale,
    }

    impl Serialize for Spec {
        #[inline(never)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            use serde::ser::SerializeStruct;
            let with_venue = self.venue.is_some();
            let with_fee = !self.deployer_fee_scale.is_default();
            let mut row =
                s.serialize_struct("Spec", 5 + with_venue as usize + with_fee as usize)?;
            row.serialize_field("outcome", &self.outcome)?;
            row.serialize_field("name", &self.name)?;
            row.serialize_field("description", &self.description)?;
            row.serialize_field("sideSpecs", &self.side_specs)?;
            row.serialize_field("quoteToken", &self.quote_token)?;
            if with_venue {
                row.serialize_field("venue", &self.venue)?;
            }
            if with_fee {
                row.serialize_field("deployerFeeScale", &self.deployer_fee_scale)?;
            }
            row.end()
        }
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    #[repr(u64)]
    pub enum QuestionStatus {
        Active(u64),
        Settled(u64),
    }

    #[derive(Serialize)]
    pub struct LinkedQuestion {
        pub question: QuestionStatus,
        pub name: String,
        pub description: String,
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct Settlement {
        pub spec: Spec,
        pub settle_fraction: Scale,
        pub details: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub question: Option<LinkedQuestion>,
    }

    #[derive(Serialize, Default)]
    pub struct Side {
        pub name: String,
    }
    #[derive(Serialize, Default)]
    pub struct Token(pub String);
    #[derive(Serialize, Default)]
    #[serde(rename_all = "camelCase")]
    pub struct OutcomeMeta {
        pub outcomes: Vec<Outcome>,
        pub questions: Vec<Question>,
        pub deployers: Vec<Deployer>,
        #[serde(skip_serializing_if = "Scale::is_default")]
        pub fee_scale: Scale,
    }
    #[derive(Serialize, Default)]
    #[serde(transparent)]
    pub struct OutcomeId(pub u64);
    #[derive(Serialize, Default)]
    #[serde(transparent)]
    pub struct SettledId(pub u64);
    #[derive(Default)]
    #[repr(C)]
    pub struct Question {
        pub name: String,
        pub description: String,
        pub question: OutcomeId,
        pub fallback_outcome: OutcomeId,
        pub named_outcomes: BTreeSet<OutcomeId>,
        pub settled_named_outcomes: BTreeSet<SettledId>,
    }
    impl Serialize for Question {
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            use serde::ser::SerializeStruct;
            let mut object = s.serialize_struct("Question", 6)?;
            object.serialize_field("question", &self.question)?;
            object.serialize_field("name", &self.name)?;
            object.serialize_field("description", &self.description)?;
            object.serialize_field("fallbackOutcome", &self.fallback_outcome)?;
            object.serialize_field("namedOutcomes", &self.named_outcomes)?;
            object.serialize_field("settledNamedOutcomes", &self.settled_named_outcomes)?;
            object.end()
        }
    }
    #[derive(Serialize, Default)]
    #[serde(rename_all = "camelCase")]
    // Layout fixture for entry specialization only. Address and sub-deployer
    // encodings are outside the outer serializer comparisons.
    pub struct Deployer {
        pub deployer: [u8; 20],
        pub venue: String,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        pub deactivated: bool,
        pub sub_deployers: (Vec<String>, u64),
    }
}

#[inline(never)]
pub fn exercise() {
    use std::hint::black_box;
    use wire::*;
    extend(&mut black_box(vec![]), black_box(&[1, 2]));
    let mut buf = Vec::new();
    let w = &mut serde_json::Serializer::new(&mut buf);
    macro_rules! field { ($($t:ty),*) => { $(entry(w,black_box("key"),black_box(&<$t>::default())).unwrap();)* } }
    field!(
        OutcomeId,
        String,
        [Side; 2],
        Token,
        Option<String>,
        Scale,
        Vec<Outcome>,
        Vec<Deployer>,
        BTreeSet<OutcomeId>,
        Vec<Question>,
        BTreeSet<SettledId>
    );
    fields(
        w,
        black_box("quoteToken"),
        black_box(&<[Token; 4]>::default()),
    )
    .unwrap();
    fields(
        w,
        black_box("venue"),
        black_box(&<[Option<String>; 4]>::default()),
    )
    .unwrap();
    fields(
        w,
        black_box("settledNamedOutcomes"),
        black_box(&<[BTreeSet<SettledId>; 4]>::default()),
    )
    .unwrap();
    let st = Settlement {
        spec: Spec::default(),
        settle_fraction: Scale(0.5),
        details: String::new(),
        question: Some(LinkedQuestion {
            question: QuestionStatus::Active(1),
            name: String::new(),
            description: String::new(),
        }),
    };
    entry(w, black_box("spec"), black_box(&st.spec)).unwrap();
    entry(w, black_box("question"), black_box(&st.question)).unwrap();
    entry(
        w,
        black_box("question"),
        black_box(&QuestionStatus::Settled(2)),
    )
    .unwrap();
    for _ in 0..3 {
        black_box(&st).serialize(&mut *w).unwrap();

        black_box(OutcomeMeta::default())
            .serialize(&mut *w)
            .unwrap();
        black_box(Outcome::default()).serialize(&mut *w).unwrap();
    }
}
