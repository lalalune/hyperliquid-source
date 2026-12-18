//! Borrowed conversion before fee trial admission (node #115, 0x36a5540).
//! The input interleaves maker and taker in each market. Validate each
//! string immediately before parsing it so the first bad rate wins.

#[derive(Debug, PartialEq)]
pub struct TrialRates {
    pub cross: f64,
    pub add: f64,
    pub spot_cross: f64,
    pub spot_add: f64,
}

#[derive(Debug, Default)]
pub struct TrialRateRequest {
    pub add: String,
    pub cross: String,
    pub spot_add: String,
    pub spot_cross: String,
}

impl TrialRateRequest {
    /// The decimal parser and shared action error belong to the caller.
    /// The limit is in UTF-8 bytes and includes exactly 100.
    #[inline]
    pub fn convert<'a, E>(
        &'a self,
        parse: impl Fn(&'a String) -> Result<f64, E>,
        too_long: impl Fn(&'a String) -> E,
    ) -> Result<TrialRates, E> {
        let short = |text: &'a String| {
            if text.len() <= 100 {
                Ok(text)
            } else {
                Err(too_long(text))
            }
        };
        Ok(TrialRates {
            cross: parse(short(&self.cross)?)?,
            add: parse(short(&self.add)?)?,
            spot_cross: parse(short(&self.spot_cross)?)?,
            spot_add: parse(short(&self.spot_add)?)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[test]
    fn order_and_failure_precedence() {
        let mut request = TrialRateRequest {
            add: "2".into(),
            cross: "1".into(),
            spot_add: "4".into(),
            spot_cross: "3".into(),
        };
        let calls = RefCell::new(Vec::new());
        let parse = |text: &String| {
            calls.borrow_mut().push(text.clone());
            text.parse::<f64>().map_err(|_| 0xb0)
        };
        let rates = request.convert(parse, |_| 0x158).unwrap();
        assert_eq!(
            [rates.cross, rates.add, rates.spot_cross, rates.spot_add],
            [1., 2., 3., 4.]
        );
        assert_eq!(*calls.borrow(), ["1", "2", "3", "4"]);

        request.add = "bad".into();
        request.spot_cross = "0".repeat(101);
        calls.borrow_mut().clear();
        assert_eq!(request.convert(parse, |_| 0x158), Err(0xb0));
        assert_eq!(*calls.borrow(), ["1", "bad"]);
        request.add = "0".repeat(100);
        assert_eq!(request.convert(parse, |_| 0x158), Err(0x158));
        assert_eq!(calls.borrow().last(), Some(&request.add));
    }

    #[test]
    fn length_is_in_bytes_and_reports_the_offending_string() {
        for i in 0..4 {
            let mut request = TrialRateRequest::default();
            let slots = [
                &mut request.add,
                &mut request.cross,
                &mut request.spot_add,
                &mut request.spot_cross,
            ];
            *slots.into_iter().nth(i).unwrap() = "é".repeat(51);
            let bad = request.convert(|_| Ok(0.0), |text| text).unwrap_err();
            assert!(std::ptr::eq(
                bad,
                [
                    &request.add,
                    &request.cross,
                    &request.spot_add,
                    &request.spot_cross
                ][i]
            ));
        }
    }
}
