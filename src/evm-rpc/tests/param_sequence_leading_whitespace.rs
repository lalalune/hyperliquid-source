use evm_rpc::param_sequence::{Element, ParamSequence, Rejection, ValueStream};

#[derive(Debug, PartialEq)]
struct Refused(i32, String, Option<String>);

impl Rejection for Refused {
    fn owned<D: AsRef<str>, M: Into<String>>(code: i32, message: M, data: Option<D>) -> Self {
        Refused(code, message.into(), data.map(|d| d.as_ref().to_owned()))
    }
}

#[derive(Debug, PartialEq)]
struct Number(u64);

impl Element for Number {
    type Error = String;

    fn next_value(stream: &mut ValueStream<'_>) -> Option<Result<Self, String>> {
        let text = stream.decoder.read.text;
        let body = text.trim_start();
        if body.is_empty() {
            return None;
        }
        let skipped = text.len() - body.len();
        let len = body.find([',', ']', ' ']).unwrap_or(body.len());
        stream.offset = skipped + len;
        Some(
            body[..len]
                .parse()
                .map(Number)
                .map_err(|_| format!("bad number {}", &body[..len])),
        )
    }
}

#[test]
fn leading_json_whitespace_before_params_array_is_accepted() {
    // A caller copying the raw params text of `"params": [1, 2]` verbatim
    // hands over the space after the colon; whitespace between values was
    // already accepted, so the first read must accept it too.
    let mut params = ParamSequence(" \t\r\n[1, 2]");
    assert_eq!(params.next::<Number, Refused>(), Ok(Number(1)));
    assert_eq!(params.next::<Number, Refused>(), Ok(Number(2)));
    assert!(params.next::<Number, Refused>().is_err());
}
