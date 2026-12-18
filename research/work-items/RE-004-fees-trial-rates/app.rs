#![forbid(unsafe_code)]
use ext::{number, Error, Text};
use std::hint::black_box;

#[derive(Debug, PartialEq)]
pub struct Rates {
    pub cross: f64,
    pub add: f64,
    pub spot_cross: f64,
    pub spot_add: f64,
}

#[inline(never)]
fn rates(request: &[Text; 4]) -> Result<Rates, Error<'_>> {
    Ok(Rates {
        cross: number(request[1].checked()?)?,
        add: number(request[0].checked()?)?,
        spot_cross: number(request[3].checked()?)?,
        spot_add: number(request[2].checked()?)?,
    })
}

fn main() {
    // Keep Rust's externally callable return convention under ThinLTO.
    let convert = black_box(rates as fn(&[Text; 4]) -> Result<Rates, Error<'_>>);
    let request = std::array::from_fn(|_| Text(String::new()));
    let _ = black_box(convert(black_box(&request)));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inputs() -> [Text; 4] {
        ["2", "1", "4", "3"].map(|s| Text(s.to_owned()))
    }

    #[test]
    fn order_and_layout() {
        assert_eq!(size_of::<Result<Rates, Error>>(), 112);
        assert_eq!(align_of::<Result<Rates, Error>>(), 16);
        assert_eq!(size_of::<Text>(), 24);
        assert_eq!(rates(&inputs()), Ok(Rates {
            cross: 1., add: 2., spot_cross: 3., spot_add: 4.,
        }));
    }

    #[test]
    fn byte_cap_and_first_failure() {
        let mut r = inputs();
        for i in [2, 3, 0, 1] {
            r[i] = Text("é".repeat(50));
            assert!(r[i].checked().is_ok());
            r[i].0.push('0');
            let Err(Error::TooLong(s)) = rates(&r) else { panic!() };
            assert!(std::ptr::eq(s, &r[i].0));
        }
    }

    #[test]
    fn propagate_error_before_later_length_check() {
        for i in [1, 0, 3, 2] {
            let mut r = inputs();
            if i != 2 {
                r[2] = Text("0".repeat(101));
            }
            r[i] = Text("bad".into());
            assert_eq!(rates(&r), Err(Error::Invalid("bad".into())));
            r[i] = Text(format!("0.{}1", "0".repeat(28)));
            assert_eq!(rates(&r), Err(Error::NoFloat));
        }
    }
}
