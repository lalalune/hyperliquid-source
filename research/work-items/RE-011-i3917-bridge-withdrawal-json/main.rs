use serde::Serialize;
use serde_json::{ser::PrettyFormatter, Serializer};
use withdrawal_json::WithdrawalVote;

fn main() {
    std::hint::black_box(
        withdrawal_json::DepositVote::serialize::<&mut Serializer<&mut Vec<u8>, PrettyFormatter>>
            as *const (),
    );
    std::hint::black_box(
        withdrawal_json::hex::<&mut Serializer<&mut Vec<u8>, PrettyFormatter>> as *const (),
    );
    std::hint::black_box(
        WithdrawalVote::serialize::<&mut Serializer<&mut Vec<u8>, PrettyFormatter>> as *const (),
    );
}
