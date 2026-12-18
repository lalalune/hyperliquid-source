#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use fee_decimal::{rate, Error};

#[path = "../../../../src/node115-fees/src/trial_rates.rs"]
mod trial;
use trial::{TrialRateRequest, TrialRates};

#[no_mangle]
pub fn trial_rates(input: &TrialRateRequest) -> Result<TrialRates, Error<'_>> {
    input.convert(rate, Error::TooLong)
}

#[test]
fn decimal_fallback_and_length_gate() {
    let mut request = TrialRateRequest {
        add: "-0.0001".into(),
        cross: "2e-4".into(),
        spot_add: "0".repeat(100),
        spot_cross: "0.001".into(),
    };
    let rates = trial_rates(&request).unwrap();
    assert_eq!(
        rates,
        TrialRates {
            cross: 0.0002,
            add: -0.0001,
            spot_cross: 0.001,
            spot_add: 0.
        }
    );
    request.spot_add.push('0');
    assert!(
        matches!(trial_rates(&request), Err(Error::TooLong(s)) if std::ptr::eq(s, &request.spot_add))
    );
    for text in ["NaN", "inf", "1e500", ""] {
        request.cross = text.into();
        assert!(matches!(trial_rates(&request), Err(Error::Parse)));
    }
}
