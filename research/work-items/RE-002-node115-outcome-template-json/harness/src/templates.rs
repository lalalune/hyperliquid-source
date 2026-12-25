//! The stored outcome templates.
use super::{records::{L1Map, Inner}, sides::SideMap};
use serde::Serialize;
#[derive(Serialize)]
pub struct TemplateId(pub String);
#[derive(Serialize)]
pub enum TemplateRole {
    StandaloneOutcome { side_names: SideMap<String> },
    Question,
    QuestionOutcome { parent: TemplateId },
}
#[repr(C)]
pub struct Template { pub n: String, pub d: String, pub k: Inner<String, KeywordHint>, pub r: TemplateRole }
impl Serialize for Template {
    #[inline]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut m = s.serialize_struct("Template", 4)?;
        m.serialize_field("r", &self.r)?;
        m.serialize_field("n", &self.n)?;
        m.serialize_field("d", &self.d)?;
        m.serialize_field("k", &self.k)?;
        m.end()
    }
}
#[derive(Serialize)]
pub struct Templates { pub ntt: L1Map<TemplateId, Template> }
/// The kind of a template keyword.
#[derive(Serialize, Clone, Copy)]
#[serde(rename_all = "camelCase")]
pub enum KeywordHint { DateTime, Date, String, ShortString, HlPerp, UInt, UDecimal }
