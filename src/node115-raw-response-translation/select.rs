//! Ordered alternatives of the forwarded transaction response (0x1751380).
use crate::collect::{Content, Entries, Halt, before_selection};
use crate::value::Value;
use crate::{Data, Decoded, Finished, finish_decoded};

#[derive(Debug, PartialEq, Eq)]
pub enum SelectionError {
    Collect(Halt),
    NoVariant,
    /// The inner RawValue parser reached an unmodeled decimal length.
    BeforeDataObject,
    OutsideUtf8,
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

fn data_value(value: &Content<'_>) -> Result<Data, SelectionError> {
    Ok(match value {
        Content::Scalar(Value::Bool(b)) => Data::Bool(*b),
        Content::Scalar(Value::Null) => Data::Null,
        Content::Scalar(Value::Bytes(bytes)) => Data::String(
            std::str::from_utf8(bytes)
                .map_err(|_| SelectionError::OutsideUtf8)?
                .to_owned(),
        ),
        Content::Unsigned(n) => Data::Unsigned(*n),
        Content::Signed(n) => Data::Signed(*n),
        Content::FloatBits(bits) => Data::Float(f64::from_bits(*bits)),
        Content::Array(items) => {
            Data::Array(items.iter().map(data_value).collect::<Result<_, _>>()?)
        }
        Content::Object(entries) => return data_object(entries),
    })
}

fn data_object(entries: &Entries<'_>) -> Result<Data, SelectionError> {
    // Only the first key goes through 0x16fe4e0. Later keys use the
    // ordinary string converter even when the spelling is identical.
    if let Some((key, child)) = entries.first()
        && key.as_ref() == b"$serde_json::private::RawValue"
    {
        let Content::Scalar(Value::Bytes(text)) = child else {
            return Err(SelectionError::NoVariant);
        };
        let inner = crate::collect::raw_document(text).map_err(|stop| match stop {
            Halt::BeforeFloat { .. } => SelectionError::BeforeDataObject,
            _ => SelectionError::NoVariant,
        })?;
        // The visitor consumes one pair. The parent rejects a remainder
        // at 0x16fd42a after the inner value has been decoded.
        let decoded = data_value(&inner)?;
        if entries.len() != 1 {
            return Err(SelectionError::NoVariant);
        }
        return Ok(decoded);
    }

    // 0x172dbca replaces the payload at +24 without moving the row.
    // The serializer walks the dense rows, never the lookup index.
    let mut positions = std::collections::BTreeMap::new();
    let mut rows: Vec<(String, Data)> = Vec::new();
    for (key, child) in entries {
        let name = std::str::from_utf8(key).map_err(|_| SelectionError::OutsideUtf8)?;
        let value = data_value(child)?;
        let index = *positions.entry(name).or_insert(rows.len());
        if index == rows.len() {
            rows.push((name.to_owned(), value));
        } else {
            rows[index].1 = value;
        }
    }
    Ok(Data::ObjectEntries(rows))
}

fn optional_data(value: &Content<'_>) -> Result<Option<Data>, SelectionError> {
    if matches!(value, Content::Scalar(Value::Null)) {
        Ok(None)
    } else {
        data_value(value).map(Some)
    }
}

fn code(value: &Content<'_>) -> Result<i32, SelectionError> {
    match value {
        Content::Unsigned(n) => i32::try_from(*n),
        Content::Signed(n) => i32::try_from(*n),
        _ => return Err(SelectionError::NoVariant),
    }
    .map_err(|_| SelectionError::NoVariant)
}

fn message(value: &Content<'_>) -> Result<Vec<u8>, SelectionError> {
    match value {
        Content::Scalar(Value::Bytes(bytes)) => Ok(bytes.to_vec()),
        _ => Err(SelectionError::NoVariant),
    }
}

fn error_fields(child: &Content<'_>) -> Result<Decoded, SelectionError> {
    use SelectionError::NoVariant;
    let (number, text, data) = match child {
        Content::Array(fields) => {
            let [first, second, rest @ ..] = fields.as_slice() else {
                return Err(NoVariant);
            };
            let number = code(first)?;
            let text = message(second)?;
            let data = rest.first().map(optional_data).transpose()?.flatten();
            if rest.len() > 1 {
                return Err(NoVariant);
            }
            (number, text, data)
        }
        Content::Object(fields) => {
            let (mut number, mut text, mut data) = (None, None, None);
            for (key, value) in fields {
                match key.as_ref() {
                    b"code" if number.is_none() => number = Some(code(value)?),
                    b"message" if text.is_none() => text = Some(message(value)?),
                    // Some(None) records an explicit null for duplicate detection.
                    b"data" if data.is_none() => data = Some(optional_data(value)?),
                    b"code" | b"message" | b"data" => return Err(NoVariant),
                    _ => {}
                }
            }
            (
                number.ok_or(NoVariant)?,
                text.ok_or(NoVariant)?,
                data.flatten(),
            )
        }
        _ => return Err(NoVariant),
    };
    Ok(Decoded::Error {
        code: number,
        message: text,
        data,
    })
}

fn error(entries: &Entries<'_>) -> Result<Decoded, SelectionError> {
    let mut found = None;
    for (key, value) in entries {
        if key.as_ref() == b"error" {
            if found.is_some() {
                return Err(SelectionError::NoVariant);
            }
            found = Some(error_fields(value)?);
        }
    }
    found.ok_or(SelectionError::NoVariant)
}

/// For UTF-8 JSON input.
/// Collect the complete object before selection. Only a successful alternative
/// reaches the trailing whitespace check at 0x1700bd0.
pub fn forwarded(input: &[u8]) -> Finished<SelectionError> {
    let (entries, close) = match before_selection(input) {
        Ok(rows) => rows,
        Err(error) => return Finished::DecodeError(SelectionError::Collect(error)),
    };
    let decoded = result(&entries).map_or_else(|| error(&entries), Ok);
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
    #[test]
    fn fallback_after_duplicate_result_and_absent_data() {
        let h = "00".repeat(32);
        let wire = format!(r#"{{"result":"{h}","error":[-32602,"b\u0061d",null],"result":0}}"#);
        assert_eq!(
            forwarded(wire.as_bytes()),
            Finished::Response(Response::Error {
                tag: 2,
                category: 5,
                code: -32602,
                message: b"bad".to_vec(),
                data: None
            })
        );
        for child in [
            r#"[2147483648,""]"#,
            r#"[-2147483649,""]"#,
            r#"[-0,""]"#,
            r#"[1,"",null,0]"#,
            r#"{"code":1,"message":"","data":null,"data":null}"#,
        ] {
            let wire = format!(r#"{{"error":{child}}}!"#);
            assert_eq!(
                forwarded(wire.as_bytes()),
                Finished::DecodeError(SelectionError::NoVariant)
            );
        }
    }

    #[test]
    fn nested_data_retains_null_and_negative_zero() {
        let wire =
            br#"{"error":{"message":"","other":true,"data":[null,[-0,"\n"]],"code":-2147483648}}"#;
        assert_eq!(
            forwarded(wire),
            Finished::Response(Response::Error {
                tag: 1,
                category: 7,
                code: i32::MIN,
                message: vec![],
                data: Some(br#"[null,[-0.0,"\n"]]"#.to_vec())
            })
        );
    }

    #[test]
    fn object_order_survives_replacement_and_nested_arrays() {
        let wire = br#"{"error":[1,"",[{},{"z":1,"a":null,"\u007a":{"b":2,"b":3},"$serde_json::private::RawValue":"[]"}]]}"#;
        let Finished::Response(Response::Error { data, .. }) = forwarded(wire) else {
            panic!("expected selected error");
        };
        assert_eq!(
            data.unwrap(),
            br#"[{},{"z":{"b":3},"a":null,"$serde_json::private::RawValue":"[]"}]"#
        );
    }

    #[test]
    fn raw_null_is_present_and_inner_errors_precede_outer_trailing_bytes() {
        let raw = br#"{"error":[1,"",{"\u0024serde_json::private::RawValue":" \tnull\r\n"}]}"#;
        assert!(
            matches!(forwarded(raw), Finished::Response(Response::Error {
            tag: 1, data: Some(bytes), ..
        }) if bytes == b"null")
        );
        for raw in [
            br#"{"error":[1,"",{"$serde_json::private::RawValue":"null!"}]}!"#.as_slice(),
            br#"{"error":[1,"",{"$serde_json::private::RawValue":"null","x":0}]}"#,
            br#"{"error":[1,"",{"$serde_json::private::RawValue":null}]}"#,
            br#"{"error":[1,"",{"a":{"$serde_json::private::RawValue":"["},"a":1}]}"#,
        ] {
            assert_eq!(
                forwarded(raw),
                Finished::DecodeError(SelectionError::NoVariant)
            );
        }
    }

    #[test]
    fn raw_depth_is_local_to_each_document() {
        for n in [127, 128] {
            let raw = format!(
                r#"{{"error":[1,"",[{{"$serde_json::private::RawValue":"{}0{}"}}]]}}"#,
                "[".repeat(n),
                "]".repeat(n)
            );
            assert_eq!(
                matches!(forwarded(raw.as_bytes()), Finished::Response(_)),
                n == 127
            );
        }
    }
}
