// MIT. Independent selector diagnostic adapter. Integer Display is licensed std.
use std::{fmt, num::ParseIntError};
#[path = "../../../src/node115-block-number-text/src/lib.rs"] mod prior;
#[no_mangle]
pub fn integer_fmt(error: &&ParseIntError, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    fmt::Display::fmt(*error, f)
}
#[derive(Debug)] pub struct MissingPrefix;
impl fmt::Display for MissingPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("hex string without 0x prefix")
    }
}
#[no_mangle]
pub fn prefix_fmt(error: &MissingPrefix, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    fmt::Display::fmt(error, f)
}
#[derive(Debug)] enum SelectorError { Integer(ParseIntError), Prefix(MissingPrefix) }
impl fmt::Display for SelectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self { Self::Integer(e) => integer_fmt(&e,f), Self::Prefix(e) => prefix_fmt(e,f) }
    }
}
fn selector(text: &str) -> Result<prior::NumberSelector, SelectorError> {
    let lower = text.to_lowercase();
    let mode = match lower.as_str() {
        "latest" => 0, "finalized" => 1, "safe" => 2, "earliest" => 3, "pending" => 4,
        s => {
            let digits = s.strip_prefix("0x").ok_or(SelectorError::Prefix(MissingPrefix))?;
            let number = u64::from_str_radix(digits,16).map_err(SelectorError::Integer)?;
            return Ok(prior::NumberSelector { raw_mode:5, number:Some(number) });
        }
    };
    Ok(prior::NumberSelector { raw_mode:mode, number:None })
}
fn check(text: &str) {
    let actual = selector(text);
    match prior::parse_number_text(text) {
        Ok(value) => assert_eq!(actual.unwrap(),value,"{text:?}"),
        Err(error) => {
            let expected = match error {
                prior::ParseError::Unrecognized => "hex string without 0x prefix",
                prior::ParseError::EmptyNumber => "cannot parse integer from empty string",
                prior::ParseError::InvalidDigit => "invalid digit found in string",
                prior::ParseError::Overflow => "number too large to fit in target type",
            };
            assert_eq!(actual.unwrap_err().to_string(),expected,"{text:?}");
        }
    }
}
fn main() {
    std::hint::black_box(integer_fmt as *const ());
    std::hint::black_box(prefix_fmt as *const ());
    let mut count=0;
    let mut test=|s:&str| {check(s); count+=1;};
    for name in ["latest","finalized","safe","earliest","pending"] {
        for s in [name.to_owned(),name.to_uppercase(),format!("{name} ")] {test(&s);}
    }
    for s in ["", "0", "0x", "0x+", "0X+", "0x-1", "0x++1", "0x１", "0x1_0", "0x1\n",
              "0x1000000000000000g", "0x10000000000000000g", "0x10000000000000000",
              "0xffffffffffffffff", "0x0000ffffffffffffffff", "0X+F"] {test(s);}
    for n in 0..=4096u64 {
        for s in [format!("0x{n:x}"),format!("0X+{n:X}"),format!("0x{n:064x}")] {test(&s);}
    }
    for c in 0..=255u32 {
        let c=char::from_u32(c).unwrap();
        for s in [format!("0x{c}"),format!("0x1{c}"),format!("0x1000000000000000{c}"),format!("{c}latest")] {test(&s);}
    }
    println!("PASS: {count} selector fixtures agree with prior parser and exact diagnostic classes");
    // All five valid std integer error kinds, including two unreachable from u64.
    let errors = [u64::from_str_radix("",16).unwrap_err(), u64::from_str_radix("g",16).unwrap_err(),
        u64::from_str_radix("10000000000000000",16).unwrap_err(),
        i8::from_str_radix("-81",16).unwrap_err(), "0".parse::<std::num::NonZeroU8>().unwrap_err()];
    let texts = ["cannot parse integer from empty string", "invalid digit found in string",
        "number too large to fit in target type", "number too small to fit in target type",
        "number would be zero for non-zero type"];
    struct Show<'a>(&'a ParseIntError);
    impl fmt::Display for Show<'_> {
        fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result {integer_fmt(&self.0,f)}
    }
    struct Reject { calls:usize }
    impl fmt::Write for Reject { fn write_str(&mut self,_:&str)->fmt::Result {self.calls+=1;Err(fmt::Error)} }
    for (i,(e,want)) in errors.iter().zip(texts).enumerate() {
        assert_eq!(Show(e).to_string(),want);
        assert_eq!(format!("{:>80.1}",Show(e)),format!("{:>80}",&want[..1]));
        let mut sink=Reject{calls:0};
        assert!(fmt::write(&mut sink,format_args!("{}",Show(e))).is_err());assert_eq!(sink.calls,1);
        println!("integer-kind-{i}: {want}");
    }
    assert_eq!(format!("{:>80.1}",MissingPrefix),"hex string without 0x prefix");
    let mut sink=Reject{calls:0};
    assert!(fmt::write(&mut sink,format_args!("{}",MissingPrefix)).is_err());assert_eq!(sink.calls,1);
    println!("prefix: {MissingPrefix}");
    println!("PASS: five valid integer kinds, six formatting-boundary and six failing-writer controls");
}
