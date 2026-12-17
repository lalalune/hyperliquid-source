//! Question status on the settlement response path, specialized to a Vec writer.
use std::io::{self, Write};

#[repr(C)]
pub enum QuestionStatus {
    Active(u64),
    Settled(u64),
}

// The caller emits the quotes. Preserve serde_json escaping inside them.
struct Contents;
impl serde_json::ser::Formatter for Contents {
    fn begin_string<W: Write + ?Sized>(&mut self, _: &mut W) -> io::Result<()> {
        Ok(())
    }
    fn end_string<W: Write + ?Sized>(&mut self, _: &mut W) -> io::Result<()> {
        Ok(())
    }
}

#[inline(never)]
fn format_escaped_str_contents(w: &mut Vec<u8>, key: &str) {
    let mut json = serde_json::Serializer::with_formatter(w, Contents);
    serde::Serializer::serialize_str(&mut json, key).unwrap()
}

#[inline(never)]
fn write_u64(w: &mut Vec<u8>, id: u64) {
    serde_json::to_writer(w, &id).unwrap()
}

#[inline(always)]
fn variant(w: &mut &mut Vec<u8>, key: &str, id: &u64) {
    w.write_all(b"{").unwrap();
    w.write_all(b"\"").unwrap();
    format_escaped_str_contents(w, key);
    w.write_all(b"\"").unwrap();
    w.write_all(b":").unwrap();
    write_u64(w, *id);
    w.write_all(b"}").unwrap();
}

// Vec writes and these primitive JSON values have no recoverable I/O error.
#[no_mangle]
pub fn encode_question_status(
    row: &QuestionStatus,
    w: &mut &mut Vec<u8>,
) -> serde_json::Result<()> {
    match row {
        QuestionStatus::Settled(n) => variant(w, "settled", n),
        QuestionStatus::Active(n) => variant(w, "active", n),
    }
    Ok(())
}

// Keep the shared reserve implementation generic over element size.
pub fn append_outcome_ids(dst: &mut Vec<u64>, ids: &[u64]) {
    dst.extend_from_slice(ids)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::size_of;

    #[test]
    fn inline_layout() {
        assert_eq!(size_of::<QuestionStatus>(), 16);
        assert_eq!(size_of::<Option<QuestionStatus>>(), 16);
        let row = QuestionStatus::Settled(42);
        let QuestionStatus::Settled(ref id) = row else {
            unreachable!()
        };
        assert_eq!(
            std::ptr::from_ref(id).addr() - std::ptr::from_ref(&row).addr(),
            8
        );
    }

    #[test]
    fn both_tags_and_growth() {
        for spare in 0..=34 {
            let mut out = Vec::with_capacity(spare + 1);
            out.push(b'[');
            encode_question_status(&QuestionStatus::Active(0), &mut &mut out).unwrap();
            out.push(b',');
            encode_question_status(&QuestionStatus::Settled(u64::MAX), &mut &mut out).unwrap();
            out.push(b']');
            assert_eq!(out, br#"[{"active":0},{"settled":18446744073709551615}]"#);
        }
    }

    #[test]
    fn contents_omit_quotes() {
        let mut out = vec![];
        format_escaped_str_contents(&mut out, "a\"\n");
        assert_eq!(out, br#"a\"\n"#);
    }
}
