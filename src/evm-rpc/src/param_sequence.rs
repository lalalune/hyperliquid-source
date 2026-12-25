/// JSON-RPC error code for parameters that cannot be decoded.
pub const INVALID_PARAMS: i32 = -32602;

/// Input bytes and the reader's position in them.
pub struct ByteRead<'a> {
    pub bytes: &'a [u8],
    pub index: usize,
    pub raw_start: usize,
}

pub struct TextRead<'a> {
    pub input: ByteRead<'a>,
    pub text: &'a str,
}

pub struct Decoder<'a> {
    pub read: TextRead<'a>,
    pub scratch: Vec<u8>,
    pub single_precision: bool,
    pub remaining_depth: u8,
}

/// State of a JSON value stream. The nesting follows the target's stack layout.
pub struct ValueStream<'a> {
    pub decoder: Decoder<'a>,
    /// Bytes consumed by complete values.
    pub offset: usize,
    pub failed: bool,
}

impl<'a> ValueStream<'a> {
    pub fn new(text: &'a str) -> Self {
        let input = ByteRead {
            bytes: text.as_bytes(),
            index: 0,
            raw_start: 0,
        };
        let offset = input.index;
        let decoder = Decoder {
            read: TextRead { input, text },
            scratch: Vec::new(),
            single_precision: false,
            remaining_depth: 128,
        };
        ValueStream {
            decoder,
            offset,
            failed: false,
        }
    }
}

/// A value that can be decoded from a JSON stream.
pub trait Element: Sized {
    type Error: ToString;
    /// Decode one value and advance the offset past it. None at end of input.
    fn next_value(stream: &mut ValueStream<'_>) -> Option<Result<Self, Self::Error>>;
}

pub trait Rejection: Sized {
    fn owned<D: AsRef<str>, M: Into<String>>(code: i32, message: M, data: Option<D>) -> Self;
}

/// The cause is kept as error data. The message is fixed.
fn invalid_params<E: ToString, R: Rejection>(cause: E) -> R {
    R::owned(INVALID_PARAMS, "Invalid params", Some(cause.to_string()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParamSequence<'a>(pub &'a str);

impl<'a> ParamSequence<'a> {
    fn next_inner<T: Element, R: Rejection>(&mut self) -> Option<Result<T, R>> {
        // JSON whitespace may precede the params array (e.g. `"params": [1]`
        // copied verbatim); later reads already trim after each value.
        let mut json = self.0.trim_start();
        match json.as_bytes().first()? {
            b']' => {
                self.0 = "";
                return None;
            }
            b'[' | b',' => json = &json[1..],
            _ => {
                let cause =
                    format!("Invalid params. Expected one of '[', ']' or ',' but found {json:?}");
                return Some(Err(invalid_params(cause)));
            }
        }
        let mut stream = ValueStream::new(json);
        // Binding the result gives both fallible calls one cleanup path.
        #[allow(clippy::let_and_return)]
        let value = match T::next_value(&mut stream)? {
            Ok(value) => {
                self.0 = json[stream.offset..].trim_start();
                Some(Ok(value))
            }
            Err(cause) => {
                // A value that fails to decode ends the sequence.
                self.0 = "";
                Some(Err(invalid_params(cause)))
            }
        };
        value
    }

    /// Read a required argument.
    #[allow(clippy::should_implement_trait)]
    pub fn next<T: Element, R: Rejection>(&mut self) -> Result<T, R> {
        match self.next_inner() {
            Some(result) => result,
            None => Err(invalid_params("No more params")),
        }
    }

    /// Read an argument that may be null or absent.
    pub fn optional_next<T, R: Rejection>(&mut self) -> Result<Option<T>, R>
    where
        Option<T>: Element,
    {
        match self.next_inner::<Option<T>, R>() {
            Some(result) => result,
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, PartialEq)]
    struct Refused(i32, String, Option<String>);
    impl Rejection for Refused {
        fn owned<D: AsRef<str>, M: Into<String>>(code: i32, message: M, data: Option<D>) -> Self {
            Refused(code, message.into(), data.map(|d| d.as_ref().to_owned()))
        }
    }

    /// A decimal integer, enough to drive the reader.
    #[derive(Debug, PartialEq)]
    struct Number(u64);

    fn token<'a>(stream: &mut ValueStream<'a>) -> Option<&'a str> {
        let text = stream.decoder.read.text;
        let body = text.trim_start();
        if body.is_empty() {
            return None;
        }
        let skipped = text.len() - body.len();
        let len = body.find([',', ']', ' ']).unwrap_or(body.len());
        stream.offset = skipped + len;
        Some(&body[..len])
    }
    impl Element for Number {
        type Error = String;
        fn next_value(stream: &mut ValueStream<'_>) -> Option<Result<Self, String>> {
            let token = token(stream)?;
            Some(
                token
                    .parse()
                    .map(Number)
                    .map_err(|_| format!("bad number {token}")),
            )
        }
    }
    impl Element for Option<Number> {
        type Error = String;
        fn next_value(stream: &mut ValueStream<'_>) -> Option<Result<Self, String>> {
            match token(stream)? {
                "null" => Some(Ok(None)),
                text => Some(
                    text.parse()
                        .map(|n| Some(Number(n)))
                        .map_err(|_| "bad".into()),
                ),
            }
        }
    }

    fn refused(data: &str) -> Refused {
        Refused(INVALID_PARAMS, "Invalid params".into(), Some(data.into()))
    }

    #[test]
    fn reads_values_in_order_then_reports_the_end() {
        let mut params = ParamSequence("[1 ,  2]");
        assert_eq!(params.next::<Number, Refused>(), Ok(Number(1)));
        assert_eq!(params.0, ",  2]");
        assert_eq!(params.next::<Number, Refused>(), Ok(Number(2)));
        assert_eq!(params.0, "]");
        assert_eq!(
            params.next::<Number, Refused>(),
            Err(refused("No more params"))
        );
        assert_eq!(params.0, "");
        assert_eq!(
            params.next::<Number, Refused>(),
            Err(refused("No more params"))
        );
    }

    #[test]
    fn optional_values_may_be_null_or_absent() {
        let mut params = ParamSequence("[null,7]");
        assert_eq!(params.optional_next::<Number, Refused>(), Ok(None));
        assert_eq!(
            params.optional_next::<Number, Refused>(),
            Ok(Some(Number(7)))
        );
        assert_eq!(params.optional_next::<Number, Refused>(), Ok(None));
        assert_eq!(
            ParamSequence("").optional_next::<Number, Refused>(),
            Ok(None)
        );
    }

    #[test]
    fn a_bad_value_ends_the_sequence() {
        let mut params = ParamSequence("[x,2]");
        assert_eq!(
            params.next::<Number, Refused>(),
            Err(refused("bad number x"))
        );
        assert_eq!(params.0, "");
    }

    #[test]
    fn a_missing_bracket_is_reported_and_leaves_the_text() {
        let mut params = ParamSequence("{\"a\"}");
        let text = r#"Invalid params. Expected one of '[', ']' or ',' but found "{\"a\"}""#;
        assert_eq!(params.next::<Number, Refused>(), Err(refused(text)));
        assert_eq!(params.0, "{\"a\"}");
    }
}
