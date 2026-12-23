#![no_std]
use core::fmt::{self, Display, Formatter};
pub struct Asset(pub u32);
pub struct Amount(pub f64);
impl Display for Asset {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl Display for Amount {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[test]
fn projected_fields_at_first_formatted_product_and_invalid_multiplier() {
    extern crate std;
    use node115_open_interest_cap::{project, Input, Outcome};
    use std::format;

    for (key, multiplier, expected) in [
        (99_899_999, 1, "99999999 1844674407370.9553"),
        (99_900_000, -1, "4294967295 0"),
    ] {
        let result = project(Input {
            sum_left: 1_844_674_407_370_955_162,
            sum_right: 0,
            multiplier,
            key,
            selector: 2,
            observed_cap_word: 0,
        })
        .unwrap();
        let Outcome::Format {
            mapped_key,
            open_interest,
            ..
        } = result.outcome
        else {
            panic!("expected format request");
        };
        // Nested default descriptors ignore width and precision of the outer formatter.
        assert_eq!(
            format!("{:012} {:.2}", Asset(mapped_key), Amount(open_interest)),
            expected
        );
    }
}
