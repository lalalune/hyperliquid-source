//! Node #115 HyperEVM scaled standard-precompile selector.
//!
//! Target: Linux x86-64 node #115
//! (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`),
//! complete `.eh_frame` FDE `0x46a0eb0..0x46a0fa1` (241 B).
//!
//! The target function tests a 20-byte address against seven constant keys and,
//! on a hit, returns the callback and gas divisor stored in the matching 40-byte
//! `.data.rel.ro` record (`0x6492f30 + 0x28 * i`). A miss returns a null callback.
//! Record layout observed in the target: address at `+0x00`, callback at `+0x18`,
//! divisor at `+0x20`.
//!
//! The callbacks here are placeholders: the target records hold relocated
//! pointers into dependency precompile code that this crate does not reproduce.
//! Only the selector body is compared.
#![forbid(unsafe_code)]

pub type Address = [u8; 20];
pub type PrecompileFn = fn(&[u8], u64) -> u64;

/// One 40-byte record of the target table.
#[repr(C)]
pub struct ScaledPrecompile {
    pub address: Address,
    pub run: PrecompileFn,
    pub divisor: u64,
}

const fn low(n: u8) -> Address {
    let mut a = [0u8; 20];
    a[19] = n;
    a
}

#[inline(never)]
pub fn ec_recover(_: &[u8], gas: u64) -> u64 {
    gas ^ 1
}
#[inline(never)]
pub fn modexp(_: &[u8], gas: u64) -> u64 {
    gas ^ 5
}
#[inline(never)]
pub fn bn_add(_: &[u8], gas: u64) -> u64 {
    gas ^ 6
}
#[inline(never)]
pub fn bn_mul(_: &[u8], gas: u64) -> u64 {
    gas ^ 7
}
#[inline(never)]
pub fn bn_pairing(_: &[u8], gas: u64) -> u64 {
    gas ^ 8
}
#[inline(never)]
pub fn blake2f(_: &[u8], gas: u64) -> u64 {
    gas ^ 9
}
#[inline(never)]
pub fn kzg_point_evaluation(_: &[u8], gas: u64) -> u64 {
    gas ^ 10
}

static SCALED_ECRECOVER: ScaledPrecompile =
    ScaledPrecompile { address: low(1), run: ec_recover, divisor: 5 };
static SCALED_MODEXP: ScaledPrecompile =
    ScaledPrecompile { address: low(5), run: modexp, divisor: 10 };
static SCALED_BN_ADD: ScaledPrecompile =
    ScaledPrecompile { address: low(6), run: bn_add, divisor: 10 };
static SCALED_BN_MUL: ScaledPrecompile =
    ScaledPrecompile { address: low(7), run: bn_mul, divisor: 10 };
static SCALED_BN_PAIRING: ScaledPrecompile =
    ScaledPrecompile { address: low(8), run: bn_pairing, divisor: 10 };
static SCALED_BLAKE2F: ScaledPrecompile =
    ScaledPrecompile { address: low(9), run: blake2f, divisor: 10 };
static SCALED_KZG: ScaledPrecompile =
    ScaledPrecompile { address: low(10), run: kzg_point_evaluation, divisor: 40 };

/// Select the scaled record for `address`, returning its callback and divisor.
#[inline(never)]
pub fn scaled_precompile(address: &Address) -> Option<(PrecompileFn, u64)> {
    let p = if *address == SCALED_ECRECOVER.address {
        &SCALED_ECRECOVER
    } else if *address == SCALED_MODEXP.address {
        &SCALED_MODEXP
    } else if *address == SCALED_BN_ADD.address {
        &SCALED_BN_ADD
    } else if *address == SCALED_BN_MUL.address {
        &SCALED_BN_MUL
    } else if *address == SCALED_BN_PAIRING.address {
        &SCALED_BN_PAIRING
    } else if *address == SCALED_BLAKE2F.address {
        &SCALED_BLAKE2F
    } else if *address == SCALED_KZG.address {
        &SCALED_KZG
    } else {
        return None;
    };
    Some((p.run, p.divisor))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_only_the_seven_scaled_addresses() {
        let expect = [(1u8, 5u64), (5, 10), (6, 10), (7, 10), (8, 10), (9, 10), (10, 40)];
        for n in 0..=255u8 {
            let got = scaled_precompile(&low(n)).map(|(_, d)| d);
            let want = expect.iter().find(|(a, _)| *a == n).map(|(_, d)| *d);
            assert_eq!(got, want, "address suffix {n:#x}");
        }
    }

    #[test]
    fn every_address_byte_participates() {
        for i in 0..19 {
            let mut a = low(1);
            a[i] = 1;
            assert!(scaled_precompile(&a).is_none(), "byte {i}");
        }
    }

    #[test]
    fn returned_callback_is_the_record_callback() {
        let (run, divisor) = scaled_precompile(&low(10)).unwrap();
        assert_eq!((run(&[], 0), divisor), (10, 40));
    }
}
