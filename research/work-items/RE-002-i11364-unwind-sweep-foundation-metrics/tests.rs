use super::records::{RecordWriter, frame};
use chrono::NaiveDateTime;
use serde::ser::{Error, Serialize, SerializeSeq, Serializer};
use std::fs;

struct Incomplete;

impl Serialize for Incomplete {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(None)?;
        seq.serialize_element(&1u8)?;
        Err(S::Error::custom("stop after the first element"))
    }
}

#[test]
fn frame_boundaries() {
    let root = std::env::temp_dir().join(format!("metric-test-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let path = root.join("output");
    let mut stream = RecordWriter::open(path.to_str().unwrap().to_owned());
    let now = NaiveDateTime::default();
    frame(&mut stream, now, &Incomplete);
    assert!(!path.exists());
    frame(&mut stream, now, &"one\ntwo");
    let mut expected = b"\"one\\ntwo\"\n".to_vec();
    assert_eq!(fs::read(&path).unwrap(), expected);
    // JSON quotes make the serialized payloads 127, 128 and 129 bytes before the LF.
    for len in 125..=127 {
        let payload = "x".repeat(len);
        frame(&mut stream, now, &payload);
        expected.extend_from_slice(format!("\"{payload}\"\n").as_bytes());
    }
    frame(&mut stream, now, &Incomplete);
    stream.flush();
    assert_eq!(fs::read(&path).unwrap(), expected);
    drop(stream);
    fs::remove_file(path).unwrap();
    fs::remove_dir(root).unwrap();
}
