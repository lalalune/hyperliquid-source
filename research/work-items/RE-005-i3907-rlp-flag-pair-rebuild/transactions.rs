#![forbid(unsafe_code)]
//! Compile all four list readers out of line. Captured code is never linked.
use alloy_consensus::{
    transaction::RlpEcdsaDecodableTx, TxEip1559, TxEip2930, TxEip4844, TxEip7702,
};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(TxEip2930::rlp_decode_signed as *const ());
    black_box(TxEip1559::rlp_decode_signed as *const ());
    black_box(TxEip4844::rlp_decode_signed as *const ());
    black_box(TxEip7702::rlp_decode_signed as *const ());
    let mut b: &[u8] = black_box(&[0xc0; 4]);
    let _ = black_box(TxEip2930::rlp_decode_signed(&mut b));
    let _ = black_box(TxEip1559::rlp_decode_signed(&mut b));
    let _ = black_box(TxEip4844::rlp_decode_signed(&mut b));
    let _ = black_box(TxEip7702::rlp_decode_signed(&mut b));
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::Signed;
    use alloy_primitives::U256;
    use alloy_rlp::{Error, Result};

    fn cases<T>(decode: fn(&mut &[u8]) -> Result<Signed<T>>, fields: &[u8]) {
        for flag in [0x80u8, 1] {
            let size = fields.len() + 3;
            for declared in [size - 1, size, size + 1] {
                let mut frame = vec![0xc0 + declared as u8];
                frame.extend_from_slice(fields);
                frame.extend_from_slice(&[flag, 1, 2, 0x42]);
                let mut input = frame.as_slice();
                let result = decode(&mut input);
                assert_eq!(input, &[0x42]);
                if declared == size {
                    let tx = result.unwrap();
                    let sig = tx.signature();
                    assert_eq!(
                        (sig.v(), sig.r(), sig.s()),
                        (flag == 1, U256::from(1), U256::from(2))
                    );
                } else {
                    assert_eq!(
                        result.err(),
                        Some(Error::ListLengthMismatch {
                            expected: declared,
                            got: size
                        })
                    );
                }
            }
        }

        // A field error wins over a short declared length. Only consumed bytes
        // of that field advance the outer cursor.
        for (tail, error, used) in [
            (
                [2, 1, 2],
                Error::Custom("invalid bool value, must be 0 or 1"),
                1,
            ),
            ([1, 0, 2], Error::LeadingZero, 2),
            ([1, 2, 0], Error::LeadingZero, 3),
        ] {
            let mut frame = vec![0xc0 + fields.len() as u8];
            frame.extend_from_slice(fields);
            frame.extend_from_slice(&tail);
            let mut input = frame.as_slice();
            assert_eq!(decode(&mut input).err(), Some(error));
            assert_eq!(input, &tail[used..]);
        }
    }

    #[test]
    fn list_framing() {
        // Empty numbers, destination, value and input, then an empty access list.
        let mut a = vec![0x80; 7];
        a.push(0xc0);
        cases(TxEip2930::rlp_decode_signed, &a);
        a.insert(0, 0x80);
        cases(TxEip1559::rlp_decode_signed, &a);

        // EIP-4844 and EIP-7702 require an address. Both end in another list.
        let mut b = vec![0x80; 5];
        b.push(0x94);
        b.extend_from_slice(&[1; 20]);
        b.extend_from_slice(&[0x80, 0x80, 0xc0, 0xc0]);
        cases(TxEip7702::rlp_decode_signed, &b);
        b.insert(b.len() - 1, 0x80);
        cases(TxEip4844::rlp_decode_signed, &b);
        println!("36 list cases passed across the four typed RLP readers");
    }
}
