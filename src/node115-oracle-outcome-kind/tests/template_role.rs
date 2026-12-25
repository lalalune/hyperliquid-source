#![cfg(feature = "json")]

use node115_oracle_outcome_kind::{OracleOutcomeKind, TemplateRole};
use serde_json::Deserializer;

fn read(bytes: &[u8]) -> serde_json::Result<TemplateRole> {
    TemplateRole::read(&mut Deserializer::from_slice(bytes))
}

#[test]
fn bare_identifier_dispatch() {
    for name in ["StandaloneOutcome", "Question", "QuestionOutcome"] {
        let kind = OracleOutcomeKind::from_name(name).unwrap();
        let result = read(format!("\"{name}\"").as_bytes());
        if let Err(error) = &result {
            assert!(error.to_string().contains("struct variant"));
        }
        assert_eq!(
            result.map(|v| v.kind()).ok(),
            (kind.tag() == 1).then_some(kind)
        );
    }
}

#[test]
fn object_dispatch_and_cursor() {
    let mut input = Deserializer::from_slice(
        br#"{"StandaloneOutcome":{"side_names":["yes","no"]}} {"Question":null} {"QuestionOutcome":{"parent":"q"}}"#,
    );
    for (tag, expected) in [
        TemplateRole::StandaloneOutcome {
            side_names: ["yes".into(), "no".into()],
        },
        TemplateRole::Question,
        TemplateRole::QuestionOutcome { parent: "q".into() },
    ]
    .into_iter()
    .enumerate()
    {
        let role = TemplateRole::read(&mut input).unwrap();
        assert_eq!(role, expected);
        assert_eq!(role.kind().tag() as usize, tag);
    }
    input.end().unwrap();
}

#[test]
fn reject_corrupt_payloads() {
    for bad in [
        r#"{"StandaloneOutcome":{"sideNames":["yes","no"]}}"#,
        r#"{"StandaloneOutcome":{"side_names":["yes"]}}"#,
        r#"{"StandaloneOutcome":{"side_names":["yes","no","x"]}}"#,
        r#"{"StandaloneOutcome":{"side_names":["yes",0]}}"#,
        r#"{"Question":nulL}"#,
        r#"{"QuestionOutcome":{"parent":7}}"#,
        r#"{"QuestionOutcome":{"parent":"q"}"#,
        r#"{"Question":null,"Question":null}"#,
    ] {
        assert!(read(bad.as_bytes()).is_err(), "{bad}");
    }
}
