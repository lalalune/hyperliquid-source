#![forbid(unsafe_code)]
#![allow(dead_code)]

//! Clean-room Rust reconstruction of Node #115 `action-wire` FDE `0x3d72170..0x3d72352`
//! (`482 B`): `<Vec<OrderStatus> as alloc::vec::spec_from_iter_nested::SpecFromIterNested>::from_iter`
//! mapping `Vec<Result<OrderSuccess, L1Error>>` (`112 B`, `align 16`) into
//! `Vec<OrderStatus>` (`48 B`, `align 8`) with a captured `&bool` (`is_frontend`) flag.

use std::hint::black_box;

/// Per-order success payload (`48 B`, `Copy`) returned inside `Result<OrderSuccess, L1Error>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OrderSuccess {
    pub kind: u8,
    pub payload: [u8; 47],
}

/// Node #115 `L1Error` layout (`112 B`, `align 16`, `#[repr(u16)]`, max tag `0x1a1`,
/// leaving niche `0x1a2` for `Result::Ok`).
#[repr(u16)]
#[derive(Debug)]
pub enum L1Error {
    Pad([u128; 6]) = 0,
    Message(String) = 2,
    PairMessage(String, String) = 3,
    Boxed(Box<dyn core::any::Any>) = 0x3d,
    Messages(Vec<String>) = 0x40,
    Last = 0x1a1,
}

/// Wire-level per-order status response (`48 B`, `align 8`): variants `0..=3` are
/// non-drop (`Resting`, `Filled`, `WaitingForFill`, `WaitingForTrigger`) and
/// variant `4` (`Error(String)`) owns a heap `String` (matching `0x3d94b30` drop check `< 4`).
#[derive(Debug, PartialEq, Eq)]
pub enum OrderStatus {
    Resting([u8; 40]),
    Filled([u8; 40]),
    WaitingForFill,
    WaitingForTrigger,
    Error(String),
}

/// Out-of-line element mapper corresponding to `#115` `0x420ca80`:
/// converts `Result<OrderSuccess, L1Error>` + `is_frontend` flag into `OrderStatus`.
#[inline(never)]
fn convert_order_result(is_frontend: bool, res: Result<OrderSuccess, L1Error>) -> OrderStatus {
    black_box((is_frontend, &res));
    match res {
        Ok(ok) => match ok.kind {
            0 => {
                let mut out = [0u8; 40];
                out.copy_from_slice(&ok.payload[..40]);
                OrderStatus::Resting(out)
            }
            1 => {
                let mut out = [0u8; 40];
                out.copy_from_slice(&ok.payload[..40]);
                OrderStatus::Filled(out)
            }
            2 => OrderStatus::WaitingForFill,
            _ => OrderStatus::WaitingForTrigger,
        },
        Err(err) => match err {
            L1Error::Message(s) => OrderStatus::Error(s),
            _ => {
                let tag = if is_frontend { "frontend_err" } else { "api_err" };
                OrderStatus::Error(tag.to_owned())
            }
        },
    }
}

/// Collects mapped order results into `Vec<OrderStatus>`, triggering the exact
/// `SpecFromIterNested::from_iter` specialization at `#115` `0x3d72170..0x3d72352`.
#[inline(never)]
pub fn collect_order_statuses(
    results: Vec<Result<OrderSuccess, L1Error>>,
    is_frontend: bool,
) -> Vec<OrderStatus> {
    let mapper = |res| convert_order_result(is_frontend, res);
    if black_box(true) {
        results.into_iter().map(mapper).collect()
    } else {
        let empty: Vec<Result<OrderSuccess, L1Error>> = black_box(Vec::new());
        empty.into_iter().map(mapper).collect()
    }
}

#[inline(never)]
pub fn keep_drop_into_iter(it: std::vec::IntoIter<Result<OrderSuccess, L1Error>>) {
    black_box(&it);
    drop(it);
}

#[inline(never)]
pub fn keep_drop_status_vec(v: Vec<OrderStatus>) {
    black_box(&v);
    drop(v);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_matches_node115_grounding() {
        assert_eq!(core::mem::size_of::<Result<OrderSuccess, L1Error>>(), 112);
        assert_eq!(core::mem::align_of::<Result<OrderSuccess, L1Error>>(), 16);
        assert_eq!(core::mem::size_of::<OrderStatus>(), 48);
        assert_eq!(core::mem::align_of::<OrderStatus>(), 8);
    }

    #[test]
    fn empty_input_returns_empty_vec() {
        let out = collect_order_statuses(Vec::new(), false);
        assert!(out.is_empty());
    }

    #[test]
    fn maps_ok_variants_and_errors_preserving_order() {
        let mut p0 = [0u8; 47];
        p0[0] = 0x11;
        let mut p1 = [0u8; 47];
        p1[0] = 0x22;
        let input = vec![
            Ok(OrderSuccess { kind: 0, payload: p0 }),
            Ok(OrderSuccess { kind: 1, payload: p1 }),
            Ok(OrderSuccess { kind: 2, payload: [0u8; 47] }),
            Ok(OrderSuccess { kind: 3, payload: [0u8; 47] }),
            Err(L1Error::Message("rejected".to_owned())),
            Err(L1Error::Last),
        ];
        let out = collect_order_statuses(input, true);
        assert_eq!(out.len(), 6);
        assert!(matches!(out[0], OrderStatus::Resting(a) if a[0] == 0x11));
        assert!(matches!(out[1], OrderStatus::Filled(a) if a[0] == 0x22));
        assert_eq!(out[2], OrderStatus::WaitingForFill);
        assert_eq!(out[3], OrderStatus::WaitingForTrigger);
        assert_eq!(out[4], OrderStatus::Error("rejected".to_owned()));
        assert_eq!(out[5], OrderStatus::Error("frontend_err".to_owned()));
    }

    #[test]
    fn api_flag_false_propagates_to_error_mapping() {
        let out = collect_order_statuses(vec![Err(L1Error::Last)], false);
        assert_eq!(out, vec![OrderStatus::Error("api_err".to_owned())]);
    }
}
