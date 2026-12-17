#![forbid(unsafe_code)]

//! Only the error descriptions are recovered. No fields or decoding rules are assumed.
use serde_core::de::{Expected, Visitor};
use std::fmt;

macro_rules! describe {
    ($($visitor:ident => $message:literal),+ $(,)?) => {
        $(
            struct $visitor;
            impl<'de> Visitor<'de> for $visitor {
                type Value = ();

                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str($message)
                }
            }
        )+

        pub fn descriptions() -> &'static [&'static dyn Expected] {
            &[$(&$visitor,)+]
        }
    }
}

describe! {
    Address => "tuple struct Address",
    TupleBucketGuard => "tuple struct BucketGuard",
    Date => "tuple struct Date",
    RawHash => "tuple struct RawHash",
    Time => "tuple struct Time",
    Unvalidated => "tuple struct Unvalidated",
    UnvalidatedCollection => "tuple struct UnvalidatedCollection",
    UnvalidatedMap => "tuple struct UnvalidatedMap",
    UnvalidatedSet => "tuple struct UnvalidatedSet",
    UnvalidatedString => "tuple struct UnvalidatedString",
    UnvalidatedVec => "tuple struct UnvalidatedVec",
    User => "tuple struct User",
    ApiSecrets => "struct ApiSecrets",
    BucketCounter => "struct BucketCounter",
    BucketGuard => "struct BucketGuard",
    BucketLimits => "struct BucketLimits",
    BugAlertAck => "struct BugAlertAck",
    DeterministicEma => "struct DeterministicEma",
    HotfixArgs => "struct HotfixArgs",
    HotfixMetadata => "struct HotfixMetadata",
    Ignore => "struct Ignore",
    LatestValue => "struct LatestValue",
    MedianStreamTracker => "struct MedianStreamTracker",
    PublisherBinaryMetadata => "struct PublisherBinaryMetadata",
    Signature => "struct Signature",
    SignedIndexedUpload => "struct SignedIndexedUpload",
    UniqueKeyState => "struct UniqueKeyState",
    ValueState => "struct ValueState",
    VisorMetadata => "struct VisorMetadata",
}

fn main() {
    std::hint::black_box(descriptions());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write;

    #[derive(Default)]
    struct Sink {
        reject: bool,
        calls: usize,
        value: String,
    }

    impl Write for Sink {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            self.calls += 1;
            self.value.push_str(s);
            if self.reject {
                Err(fmt::Error)
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn one_write_with_no_padding_even_on_error() {
        let mut distinct = std::collections::BTreeSet::new();
        for visitor in descriptions() {
            let label = visitor.to_string();
            assert!(distinct.insert(label.clone()));
            for reject in [false, true] {
                let mut sink = Sink {
                    reject,
                    ..Sink::default()
                };
                let outcome = write!(&mut sink, "{visitor:60.3}");
                assert_eq!(outcome.is_err(), reject);
                assert_eq!(sink.calls, 1);
                assert_eq!(sink.value, label);
            }
        }
        assert_eq!(distinct.len(), 29);
    }
}
