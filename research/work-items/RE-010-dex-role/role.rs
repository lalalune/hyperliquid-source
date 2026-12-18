use serde::Serialize;
use std::hint::black_box;

pub mod types {
    use super::*;
    #[derive(Serialize)]
    pub struct TemplateText(pub String);
}
use types::*;
pub mod role {
    use super::*;
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
    pub enum TemplateRole {
        StandaloneOutcome {
            side_names: (TemplateText, TemplateText),
        },
        Question,
        QuestionOutcome {
            parent: TemplateText,
        },
    }
}
// Additional consumers share the same field writers across modules.
pub mod other {
    use super::*;
    #[derive(Serialize)]
    pub enum Alternate {
        Names {
            values: (TemplateText, TemplateText),
        },
        Root {
            id: TemplateText,
        },
        Branch {
            group: TemplateText,
        },
    }
    #[derive(Serialize)]
    pub struct Fields {
        pub id: TemplateText,
        pub title: String,
        pub names: (TemplateText, TemplateText),
    }
}

fn capture<'a, T: Serialize>() {
    type Output<'b> = serde_json::Serializer<&'b mut Vec<u8>, serde_json::ser::PrettyFormatter<'b>>;
    black_box(T::serialize::<&mut Output<'_>> as fn(&T, &'a mut Output<'a>) -> _);
}
#[inline(never)]
pub fn exercise_all(_: &[u8]) {
    capture::<role::TemplateRole>();
    capture::<other::Alternate>();
    capture::<other::Fields>();
    capture::<String>();
    capture::<DisplayValue>();
}

pub struct DisplayValue(pub String);
impl Serialize for DisplayValue {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.0)
    }
}
