//! RE-010, node #115. Payload layout hypothesis from the two allocation
//! paths, 20-byte copy and one-byte flag in the 0x5133830 clone.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub mod payload {
    #[derive(Clone, Copy)]
    pub struct Account(pub [u8; 20]);
    #[derive(Clone)]
    pub struct Text(pub String);
    #[derive(Clone)]
    pub struct Transfer {
        pub account: Account,
        pub deposit: bool,
        pub token: Text,
        pub amount: Text,
    }
}
use payload::*;
#[inline(never)]
fn transfer_clone(payload: &Transfer) -> Transfer {
    payload.clone()
}

fn main() {
    let input = Transfer {
        account: Account([0; 20]),
        deposit: false,
        token: Text(String::new()),
        amount: Text(String::new()),
    };
    std::hint::black_box(transfer_clone(std::hint::black_box(&input)));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn payload_offsets() {
        assert_eq!(size_of::<Transfer>(), 72);
        assert_eq!(offset_of!(Transfer, token), 0);
        assert_eq!(offset_of!(Transfer, amount), 24);
        assert_eq!(offset_of!(Transfer, account), 48);
        assert_eq!(offset_of!(Transfer, deposit), 68);
    }

    #[test]
    fn independent_buffers() {
        for token in ["", "T", "τ:9"] {
            for amount in ["", "0", "012345678901234567890"] {
                for deposit in [false, true] {
                    let mut input = Transfer {
                        account: Account(std::array::from_fn(|i| i as u8)),
                        deposit,
                        token: Text(String::with_capacity(64)),
                        amount: Text(String::with_capacity(64)),
                    };
                    input.token.0.push_str(token);
                    input.amount.0.push_str(amount);
                    let result = transfer_clone(&input);
                    assert_eq!(result.account.0, input.account.0);
                    assert_eq!(result.deposit, deposit);
                    for (src, dst) in [
                        (&input.token, &result.token),
                        (&input.amount, &result.amount),
                    ] {
                        assert_eq!(dst.0, src.0);
                        assert_eq!(dst.0.capacity(), src.0.len());
                        assert_ne!(src.0.as_ptr(), dst.0.as_ptr());
                    }
                }
            }
        }
    }
}
