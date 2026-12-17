//! Node 115 HyperEVM read precompile 0x0809 callback at ELF VA 0x38e3b40.
//! Observed: the 2000-byte input bound, the 1000 + 33 * len admission, the
//! 32-byte ABI word holding the block number read through self+0x30 then
//! +0x28, the 1000 + 33 * (len + 32) charge and the out-of-gas word.
//! Inferred: names, and the result and context types below, which are
//! layout representatives rather than recovered declarations.
#![forbid(unsafe_code)]

use alloy_primitives::Bytes;
use alloy_sol_types::SolValue;
use node115_read_admission::{input_charge, BASE_GAS, GAS_PER_BYTE};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Successful output: bytes at +0, charged gas at +0x20.
pub struct Output {
    pub bytes: Bytes,
    pub gas_used: u64,
}

/// Representative error. Only OutOfGas is observed, written as
/// 0x8000000000000001 at +8 with a zero bytes vtable at +0.
pub enum Error {
    Fatal(String),
    Reserved,
    OutOfGas,
}

/// Representative block context with the L1 block number at +0x28.
#[repr(C)]
pub struct BlockContext {
    pub preceding: [u64; 5],
    pub l1_block_number: u64,
}

/// Representative callback state with the block context pointer at +0x30.
#[repr(C)]
pub struct ReadPrecompile<'a> {
    pub preceding: [u64; 6],
    pub block: &'a BlockContext,
}

/// Callback taking self, the input slice and the gas limit, as at 0x38e3b40.
pub type Callback = fn(&ReadPrecompile<'static>, &[u8], u64) -> Result<Output, Error>;

/// Taking the address keeps the full callback ABI, as the precompile table does.
#[used]
pub static NODE115_L1_BLOCK_NUMBER: Callback = ReadPrecompile::<'static>::l1_block_number;

impl ReadPrecompile<'_> {
    /// 0x38e3b40.
    #[inline(never)]
    pub fn l1_block_number(&self, input: &[u8], gas_limit: u64) -> Result<Output, Error> {
        let Some(charge) = input_charge(input.len(), gas_limit) else {
            return Err(Error::OutOfGas);
        };
        let bytes: Bytes = self.block.l1_block_number.abi_encode().into();
        let gas_used = BASE_GAS + charge + GAS_PER_BYTE * bytes.len() as u64;
        if gas_used > gas_limit {
            return Err(Error::OutOfGas);
        }
        Ok(Output { bytes, gas_used })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(len: usize, gas_limit: u64, number: u64) -> Result<Output, Error> {
        let block: &'static BlockContext = Box::leak(Box::new(BlockContext {
            preceding: [0; 5],
            l1_block_number: number,
        }));
        let state = ReadPrecompile {
            preceding: [0; 6],
            block,
        };
        NODE115_L1_BLOCK_NUMBER(&state, &vec![0xa5; len], gas_limit)
    }

    #[test]
    fn word_and_charge() {
        let out = call(4, 1000 + 33 * 36, 0x0102_0304_0506_0708).ok().unwrap();
        let mut word = [0u8; 32];
        word[24..].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&out.bytes[..], &word);
        assert_eq!(out.gas_used, 2056 + 33 * 4);
    }

    #[test]
    fn boundaries() {
        for len in [0, 1, 1999, 2000] {
            let full = 2056 + 33 * len as u64;
            assert!(call(len, full, 7).is_ok());
            assert!(matches!(call(len, full - 1, 7), Err(Error::OutOfGas)));
            assert!(matches!(
                call(len, 1000 + 33 * len as u64, 7),
                Err(Error::OutOfGas)
            ));
        }
        assert!(matches!(call(2001, u64::MAX, 7), Err(Error::OutOfGas)));
        assert_eq!(
            call(0, u64::MAX, u64::MAX).ok().unwrap().bytes[24..],
            [0xff; 8]
        );
    }
}
