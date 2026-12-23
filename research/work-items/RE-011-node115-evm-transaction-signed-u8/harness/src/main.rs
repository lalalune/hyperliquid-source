//! Reads (Time, TransactionSigned) pairs with rmp-serde. A msgpack bin payload handed to the tuple visitor arrives
//! as serde's SeqDeserializer over its bytes, so each element decoder is instantiated over U8Deserializer with the
//! rmp-serde error. Nothing here runs: the object files are compared, the program is never executed.
use alt_evm_decode::state::Time;
use alt_evm_decode::TransactionSigned;

type Pair = (Time, TransactionSigned);

fn main() {
    let b: &[u8] = std::hint::black_box(&[]);
    let _ = std::hint::black_box(rmp_serde::from_slice::<Pair>(b));
}
