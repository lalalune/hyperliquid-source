// SPDX-License-Identifier: MIT
// The auxiliary reader creates an additional I/O error cleanup in the JSON codegen unit.
#[derive(De)]
pub struct Event {
    pub id: u64,
    #[serde(skip)]
    pub error: Option<std::io::Error>,
}
type D<'a> = serde_json::Deserializer<serde_json::de::StrRead<'a>>;
type Read<T> = fn(&'static mut D<'static>) -> Result<T, serde_json::Error>;
#[unsafe(no_mangle)]
pub static SECOND: Read<Event> = De::deserialize;

#[test]
fn nested_json() {
    let key = "1".repeat(40);
    let text = format!(r#"[["{key}",{{"F":{{"b":1.5,"s":2,"r":[1,2,3,4]}}}}]]"#);
    let states = from_json(&text).unwrap().0;
    let inner = states.get_index(0).unwrap().1.F.as_ref().unwrap();
    assert_eq!((inner.b.0, inner.s), (1.5, 2.0));
    assert_eq!(inner.r.0, [1., 2., 3., 4.]);
    for end in 0..text.len() {
        assert!(from_json(&text[..end]).is_err());
    }
}

#[test]
fn duplicate_outer_fields() {
    let user = "2".repeat(40);
    for (key, value) in [("m", "[]"), ("l", "null"), ("r", "null"), ("T", "[]"), ("F", "null")] {
        let text = format!(r#"[["{user}",{{"{key}":{value},"{key}":{value}}}]]"#);
        let msg = from_json(&text).err().unwrap().to_string();
        assert!(msg.contains(&format!("duplicate field `{key}`")), "{msg}");
    }
    let short = format!(r#"[["{user}"]]"#);
    assert!(from_json(&short).err().unwrap().to_string().contains("tuple of size 2"));
}

#[test]
fn expected_bytes() {
    let mut buf = [0u8; 20];
    assert_eq!(ExpectedLen::Exact(&mut buf).to_string(), "20 bytes");
    assert_eq!(ExpectedLen::Between(1, &mut buf).to_string(), "between (1; 20] bytes");
    let err = from_json(r#"[["00",{}]]"#).err().unwrap().to_string();
    assert!(err.contains("byte array containing 20 bytes"), "{err}");
}
