#![forbid(unsafe_code)]
use std::fmt::Debug;
use std::hint::black_box;

#[derive(Debug)]
struct Round(u64);
#[derive(Debug)]
struct SystemNonce(Nonce);
#[derive(Debug)]
struct Nonce(u64);
#[derive(Debug)]
struct Time(clock::Time);
mod clock {
    #[derive(Debug)]
    pub struct Time(pub chrono::NaiveDateTime);
}
#[derive(Debug)]
struct ConsensusTxHash(primitive_types::H256);
#[derive(Debug)]
struct Hardfork {
    version: u64,
    round: Round,
}
#[derive(Debug)]
struct Context {
    hardfork_height: u64,
    hardfork: Hardfork,
    height: u64,
    tx_index: Option<u64>,
    round: Round,
    time: Time,
    prev_time: Time,
    next_oid: u64,
    next_lid: u64,
    next_twap_id: u64,
    system_nonce: SystemNonce,
    use_system_nonce: bool,
    maybe_operate_with_abstraction_reentrancy_counter: u64,
}

fn emit_one<T: Debug>() {
    black_box(T::fmt as fn(&T, &mut std::fmt::Formatter<'_>) -> std::fmt::Result);
}

fn emit<T: Debug>() {
    emit_one::<T>();
    emit_one::<&T>();
}

fn main() {
    emit::<Round>();
    emit::<bool>();
    emit::<Nonce>();
    emit::<SystemNonce>();
    emit::<Time>();
    emit::<primitive_types::H256>();
    emit::<ConsensusTxHash>();
    emit::<Hardfork>();
    emit::<Context>();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_time_and_counter() {
        let date = chrono::NaiveDate::from_ymd_opt(2024, 2, 29).unwrap();
        let tick = date.and_hms_nano_opt(23, 59, 59, 1).unwrap();
        assert_eq!(
            format!("{:?}", Time(clock::Time(tick))),
            "Time(Time(2024-02-29T23:59:59.000000001))"
        );
        assert_eq!(
            format!("{:?}", SystemNonce(Nonce(u64::MAX))),
            "SystemNonce(Nonce(18446744073709551615))"
        );
        assert_eq!(format!("{:?}", Round(0)), "Round(0)");
    }

    #[test]
    fn padded_transaction_hash() {
        let mut bytes = [0; 32];
        bytes[31] = 0xab;
        let value = ConsensusTxHash(primitive_types::H256(bytes));
        let hex = format!("0x{}ab", "00".repeat(31));
        assert_eq!(format!("{value:?}"), format!("ConsensusTxHash({hex})"));
        assert_eq!(
            format!("{value:#?}"),
            format!("ConsensusTxHash(\n    {hex},\n)")
        );
    }
}
