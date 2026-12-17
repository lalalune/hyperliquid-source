//! Ordered alternatives of the forwarded transaction response (0x1751380).
use crate::collect::{Content, Entries, Halt, before_selection};
use crate::value::Value;
use crate::{Decoded, Finished, finish_decoded};

#[derive(Debug, PartialEq, Eq)]
pub enum SelectionError {
    Collect(Halt),
    BeforeErrorAlternative,
}

fn byte(value: &Content<'_>) -> Option<u8> {
    match value {
        Content::Unsigned(n) => u8::try_from(*n).ok(),
        Content::Signed(n) => u8::try_from(*n).ok(),
        _ => None,
    }
}

fn hash(value: &Content<'_>) -> Option<[u8; 32]> {
    let mut out = [0; 32];
    match value {
        Content::Scalar(Value::Bytes(text)) => {
            let digits = text.strip_prefix(b"0x").unwrap_or(text);
            if digits.len() != 64 {
                return None;
            }
            for (slot, pair) in out.iter_mut().zip(digits.chunks_exact(2)) {
                let high = char::from(pair[0]).to_digit(16)?;
                let low = char::from(pair[1]).to_digit(16)?;
                *slot = (high << 4 | low) as u8;
            }
        }
        Content::Array(values) => {
            let mut iter = values.iter();
            for slot in &mut out {
                *slot = byte(iter.next()?)?;
            }
            // 0x173fe95 probes once more. The reader advances even on
            // conversion failure, which this probe alone discards. The
            // enclosing 0x16fd92c still rejects any unconsumed records.
            if iter.next().and_then(byte).is_some() || !iter.as_slice().is_empty() {
                return None;
            }
        }
        _ => return None,
    }
    Some(out)
}

fn result(entries: &Entries<'_>) -> Option<Decoded> {
    let mut found = None;
    for (key, value) in entries {
        if key.as_ref() == b"result" {
            if found.is_some() {
                return None;
            }
            found = Some(Decoded::Success(hash(value)?));
        }
    }
    found
}

/// Collect the complete object before selection. Only a successful alternative
/// reaches the trailing whitespace check at 0x1700bd0.
pub fn forwarded(input: &[u8]) -> Finished<SelectionError> {
    let (entries, close) = match before_selection(input) {
        Ok(rows) => rows,
        Err(error) => return Finished::DecodeError(SelectionError::Collect(error)),
    };
    let decoded = result(&entries).ok_or(SelectionError::BeforeErrorAlternative);
    finish_decoded(input, close + 1, decoded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Response;

    #[test]
    fn priority_and_duplicate_after_unescaping() {
        let text = "aF".repeat(32);
        let ok = format!(r#"{{"error":null,"resul\u0074":"0x{text}"}} "#);
        assert_eq!(
            forwarded(ok.as_bytes()),
            Finished::Response(Response::Success {
                tag: 3,
                hash: [175; 32]
            })
        );
        let twice = format!(r#"{{"result":"{text}","resul\u0074":false}}!"#);
        assert!(matches!(
            forwarded(twice.as_bytes()),
            Finished::DecodeError(_)
        ));
        assert!(matches!(
            forwarded(ok.trim().replace('}', ",}").as_bytes()),
            Finished::DecodeError(SelectionError::Collect(_))
        ));
    }

    #[test]
    fn probe_consumes_one_failed_element_only() {
        let prefix = "1,".repeat(32);
        for (tail, success) in [
            ("null", true),
            ("256", true),
            ("0", false),
            ("null,0", false),
        ] {
            let json = format!(r#"{{"result":[{prefix}{tail}]}}"#);
            assert_eq!(
                matches!(
                    forwarded(json.as_bytes()),
                    Finished::Response(Response::Success { .. })
                ),
                success
            );
        }
    }
}
