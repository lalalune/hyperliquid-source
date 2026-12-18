#![forbid(unsafe_code)]
use serde::{ser::SerializeMap, Serialize};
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
        s.serialize_str(&self.0.to_string())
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
        pub outcome: u64,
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
        pub outcome: u64,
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
    #[derive(Default)]
    #[repr(C)]
    pub struct Question {
        pub name: String,
        pub description: String,
        pub question: u64,
        pub fallback_outcome: u64,
        pub named_outcomes: Vec<u64>,
        pub settled_named_outcomes: Vec<u64>,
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

#[cfg(test)]
mod tests {
    use super::{wire::*, Scale};

    #[test]
    fn settlement_question_and_spec() {
        assert_eq!(size_of::<Spec>(), 160);
        assert_eq!(size_of::<LinkedQuestion>(), 64);
        assert_eq!(offset_of!(Settlement, question), 0);
        assert_eq!(offset_of!(Settlement, spec), 64);
        assert_eq!(offset_of!(Settlement, details), 224);
        assert_eq!(offset_of!(Settlement, settle_fraction), 248);
        let mut row = Settlement {
            spec: Spec::default(),
            settle_fraction: Scale(0.5),
            details: String::new(),
            question: None,
        };
        let empty = serde_json::to_string(&row).unwrap();
        assert!(empty.starts_with(r#"{"spec":{"outcome":0,"name":""#));
        assert!(empty.ends_with(r#""details":""}"#));
        row.question = Some(LinkedQuestion {
            question: QuestionStatus::Settled(u64::MAX),
            name: String::new(),
            description: String::new(),
        });
        let full = serde_json::to_string(&row).unwrap();
        assert!(full.ends_with(r#""question":{"question":{"settled":18446744073709551615},"name":"","description":""}}"#));
        assert_eq!(
            serde_json::to_string(&QuestionStatus::Active(0)).unwrap(),
            r#"{"active":0}"#
        );
    }
    use std::mem::{offset_of, size_of};

    #[test]
    fn strides_and_offsets() {
        assert_eq!(size_of::<Outcome>(), 160);
        assert_eq!(size_of::<Question>(), 112);
        assert_eq!(size_of::<Deployer>(), 80);
        assert_eq!(offset_of!(OutcomeMeta, fee_scale), 72);
        assert_eq!(offset_of!(Outcome, venue), 120);
        assert_eq!(offset_of!(Outcome, outcome), 144);
        assert_eq!(offset_of!(Outcome, deployer_fee_scale), 152);
    }

    #[test]
    fn zero_suppression_is_bitwise() {
        assert!(Scale(0.0).is_default());
        for v in [-0.0, f64::from_bits(1), -1.0, 1.0, f64::INFINITY, f64::NAN] {
            assert!(!Scale(v).is_default());
        }
    }

    #[test]
    fn field_order_and_presence() {
        let mut meta = OutcomeMeta::default();
        assert_eq!(
            serde_json::to_string(&meta).unwrap(),
            r#"{"outcomes":[],"questions":[],"deployers":[]}"#
        );
        let mut row = Outcome {
            outcome: u64::MAX,
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_string(&row).unwrap(),
            r#"{"outcome":18446744073709551615,"name":"","description":"","sideSpecs":[{"name":""},{"name":""}],"quoteToken":""}"#
        );
        row.venue = Some(String::new());
        row.deployer_fee_scale = Scale(-0.0);
        meta.outcomes.push(row);
        meta.fee_scale = Scale(1.0);
        let s = serde_json::to_string(&meta).unwrap();
        assert!(s.contains(r#""venue":"","deployerFeeScale":"#));
        assert!(s.contains(r#""deployers":[],"feeScale":"#));
    }
}
