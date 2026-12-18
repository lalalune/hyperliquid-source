//! RE-007 #3916. In-place prefix candidate for node #115 at 0x3d5e540.
//! Layout stand-ins for unobserved error arms from node115-risk-question-template.
//! Only Overflow is produced here. The last word's meaning remains unresolved.
#[repr(u16)]
pub enum RiskError {
    Msg(String) = 0,
    Pair(String, String) = 2,
    Missing = 0xfc,
    Static(&'static str) = 0x191,
    Sub(u8) = 0x193,
    S0(String, Vec<u64>, String) = 16,
    S1(String, Vec<u64>, String) = 17,
    S2(String, Vec<u64>, String) = 18,
    S3(String, Vec<u64>, String) = 19,
    S4(String, Vec<u64>, String) = 20,
    S5(String, Vec<u64>, String) = 21,
    S6(String, Vec<u64>, String) = 22,
    S7(String, Vec<u64>, String) = 23,
    S8(String, Vec<u64>, String) = 24,
    S9(String, Vec<u64>, String) = 25,
    S10(String, Vec<u64>, String) = 26,
    S11(String, Vec<u64>, String) = 27,
    S12(String, Vec<u64>, String) = 28,
    S13(String, Vec<u64>, String) = 29,
    S14(String, Vec<u64>, String) = 30,
    S15(String, Vec<u64>, String) = 31,
    S16(String, Vec<u64>, String) = 32,
    S17(String, Vec<u64>, String) = 33,
    S18(String, Vec<u64>, String) = 34,
    S19(String, Vec<u64>, String) = 35,
    S20(String, Vec<u64>, String) = 36,
    S21(String, Vec<u64>, String) = 37,
    S22(String, Vec<u64>, String) = 38,
    S23(String, Vec<u64>, String) = 39,
    B(Box<RiskError>) = 0x100,
    W(String, String, String, String, u64) = 0x101,
    Overflow(String, u64) = 0x109,
    Last = 0x1a1,
}
type Row = ([u8; 20], u64);
pub struct Input<'a> {
    rows: std::vec::IntoIter<Row>,
    target: &'a u64,
    denom: &'a u64,
    min: &'a u64,
    total: &'a mut u64,
    err: &'a mut Option<RiskError>,
}

#[no_mangle]
pub fn collect_rows(
    Input {
        rows,
        target,
        denom,
        min,
        total,
        err,
    }: Input,
) -> Vec<Row> {
    let i = rows.filter_map(|(user, weight)| {
        let n = *target as f64;
        let ratio = weight as f64 / *denom as f64;
        let x = (0.0..=1.01).contains(&ratio).then_some(ratio).unwrap() * n;
        let amount = if !x.is_finite() {
            0.0
        } else if x > u64::MAX as f64 {
            u64::MAX as f64
        } else {
            x
        } as u64;
        if amount < *min {
            return None;
        }
        if let Some(sum) = total.checked_add(amount) {
            *total = sum;
            return Some(Some((user, amount)));
        }
        *err = Some(RiskError::Overflow(
            format!(
                "error while computing existing token balances total_wei={} marginal_wei={}",
                *total, amount
            ),
            amount,
        ));
        Some(None)
    });
    i.map_while(std::convert::identity).collect()
}
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box(collect_rows as fn(Input) -> Vec<Row>);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(
        weights: &[u64],
        target: u64,
        denom: u64,
        min: u64,
        total: &mut u64,
        err: &mut Option<RiskError>,
    ) -> Vec<Row> {
        let v: Vec<Row> = weights
            .iter()
            .enumerate()
            .map(|(i, w)| ([i as u8; 20], *w))
            .collect();
        let old = (v.as_ptr(), v.capacity());
        let out = collect_rows(Input {
            rows: v.into_iter(),
            target: &target,
            denom: &denom,
            min: &min,
            total,
            err,
        });
        assert_eq!(old, (out.as_ptr(), out.capacity()));
        out
    }
    #[test]
    fn empty_and_threshold() {
        let mut total = 5;
        let mut error = None;
        assert!(sample(&[], 1, 0, 0, &mut total, &mut error).is_empty());
        assert_eq!(
            sample(&[1, 2, 1, 3], 7, 7, 2, &mut total, &mut error),
            vec![([1; 20], 2), ([3; 20], 3)]
        );
        assert_eq!(total, 10);
        assert!(error.is_none());
    }
    #[test]
    fn floor_and_saturate() {
        let mut total = 0;
        assert_eq!(sample(&[1], 5, 2, 0, &mut total, &mut None)[0].1, 2);
        total = 0;
        assert_eq!(
            sample(&[101], u64::MAX, 100, 0, &mut total, &mut None)[0].1,
            u64::MAX
        );
        assert_eq!(total, u64::MAX);
    }
    #[test]
    fn stop_at_carry() {
        let mut total = u64::MAX - 1;
        let mut err = Some(RiskError::Msg(String::from("prior")));
        assert_eq!(
            sample(&[1, 2, 9], 3, 3, 0, &mut total, &mut err),
            vec![([0; 20], 1)]
        );
        assert_eq!(total, u64::MAX);
        match err {
            Some(RiskError::Overflow(message,2))=>assert_eq!(message,"error while computing existing token balances total_wei=18446744073709551615 marginal_wei=2"),
            _=>panic!("missing overflow")
        }
    }
    #[test]
    #[should_panic(expected = "Option::unwrap")]
    fn over_ratio() {
        sample(&[102], 1, 100, 0, &mut 0, &mut None);
    }
    #[test]
    #[should_panic(expected = "Option::unwrap")]
    fn unordered_ratio() {
        sample(&[0], 1, 0, 0, &mut 0, &mut None);
    }
}
