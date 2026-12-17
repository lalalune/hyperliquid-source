#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Independent clean-room reconstruction of 5 node #115 first-party `consensus`
//! `bincode_fork` `Vec<T>` decode monomorphizations:
//!   - 0x5824340 (555 B): Vec<ConsensusTxHash> (`[u8; 32]`)
//!   - 0x5824840 (795 B): Vec<(ConsensusTxHash, Tx)> (`([u8; 32], Arc<Vec<u8>>)`)
//!   - 0x5824c60 (696 B): Vec<Arc<Block>> (`Arc<BlockPayload>`)
//!   - 0x58258f0 (693 B): Vec<(Validator, (Round, Signature))> (`TcSigRow`, 104 B)
//!   - 0x5825e60 (687 B): Vec<(Validator, Signature)> (`QcSigRow`, 96 B)

use bincode_fork::*;
use consensus_types::*;
use std::hint::black_box;
use std::sync::Arc;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

const MAX_PREALLOCATION_SIZE: usize = 1024 * 1024;

#[inline(always)]
fn claim_container_read<T, R: Reader>(
    d: &mut DecoderImpl<R, Configuration>,
    len: usize,
) -> Result<(), DecodeError> {
    if let Some(limit) = d.config.limit {
        let bytes = len
            .checked_mul(core::mem::size_of::<T>())
            .ok_or_else(|| DecodeError::LimitExceeded)?;
        let next = d
            .bytes_read
            .checked_add(bytes)
            .ok_or_else(|| DecodeError::LimitExceeded)?;
        d.bytes_read = next;
        if next > limit {
            return Err(DecodeError::LimitExceeded);
        }
    }
    Ok(())
}

#[inline(always)]
fn unclaim_bytes_read<R: Reader>(d: &mut DecoderImpl<R, Configuration>, n: usize) {
    if d.config.limit.is_some() {
        d.bytes_read -= n;
    }
}

#[inline(never)]
pub fn decode_vec_with<T, R: Reader>(
    d: &mut DecoderImpl<R, Configuration>,
    decode_elem: fn(&mut DecoderImpl<R, Configuration>) -> Result<T, DecodeError>,
) -> Result<Vec<T>, DecodeError> {
    let len = u64::decode(d)? as usize;
    if d.config.limit.is_some() {
        claim_container_read::<T, R>(d, len)?;
    }
    let prealloc = len.min(MAX_PREALLOCATION_SIZE / core::mem::size_of::<T>());
    let mut vec = Vec::with_capacity(prealloc);
    for _ in 0..len {
        unclaim_bytes_read(d, core::mem::size_of::<T>());
        vec.push(decode_elem(d)?);
    }
    Ok(vec)
}

fn main() {
    force_grow_instances();
    type Dec<'s> = DecoderImpl<SliceReader<'s>, Configuration>;
    black_box(
        decode_vec_with::<[u8; 32], SliceReader<'static>>
            as fn(
                &mut Dec<'static>,
                fn(&mut Dec<'static>) -> Result<[u8; 32], DecodeError>,
            ) -> Result<Vec<[u8; 32]>, DecodeError>,
    );
    black_box(
        decode_vec_with::<([u8; 32], Arc<Vec<u8>>), SliceReader<'static>>
            as fn(
                &mut Dec<'static>,
                fn(&mut Dec<'static>) -> Result<([u8; 32], Arc<Vec<u8>>), DecodeError>,
            ) -> Result<Vec<([u8; 32], Arc<Vec<u8>>)>, DecodeError>,
    );
    black_box(
        decode_vec_with::<Arc<BlockPayload>, SliceReader<'static>>
            as fn(
                &mut Dec<'static>,
                fn(&mut Dec<'static>) -> Result<Arc<BlockPayload>, DecodeError>,
            ) -> Result<Vec<Arc<BlockPayload>>, DecodeError>,
    );
    black_box(
        decode_vec_with::<TcSigRow, SliceReader<'static>>
            as fn(
                &mut Dec<'static>,
                fn(&mut Dec<'static>) -> Result<TcSigRow, DecodeError>,
            ) -> Result<Vec<TcSigRow>, DecodeError>,
    );
    black_box(
        decode_vec_with::<QcSigRow, SliceReader<'static>>
            as fn(
                &mut Dec<'static>,
                fn(&mut Dec<'static>) -> Result<QcSigRow, DecodeError>,
            ) -> Result<Vec<QcSigRow>, DecodeError>,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dec_hash<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<[u8; 32], DecodeError> {
        <[u8; 32] as Decode>::decode(d)
    }

    #[test]
    fn decodes_hash_vector_and_enforces_limit() {
        let mut wire = Vec::new();
        wire.extend_from_slice(&2u64.to_le_bytes());
        wire.extend_from_slice(&[0xAAu8; 32]);
        wire.extend_from_slice(&[0xBBu8; 32]);

        let mut ok_dec = DecoderImpl {
            reader: SliceReader { slice: &wire },
            config: Configuration { limit: Some(64) },
            bytes_read: 0,
        };
        let hashes = decode_vec_with(&mut ok_dec, dec_hash).expect("valid 2-hash vector");
        assert_eq!(hashes, vec![[0xAAu8; 32], [0xBBu8; 32]]);
        assert_eq!(ok_dec.bytes_read, 0);

        let mut over_dec = DecoderImpl {
            reader: SliceReader { slice: &wire },
            config: Configuration { limit: Some(63) },
            bytes_read: 0,
        };
        assert!(matches!(
            decode_vec_with(&mut over_dec, dec_hash),
            Err(DecodeError::LimitExceeded)
        ));
    }

    #[test]
    fn rejects_overflow_and_element_error_drops_partial_arcs() {
        let mut wire = Vec::new();
        wire.extend_from_slice(&(usize::MAX as u64).to_le_bytes());
        let mut dec = DecoderImpl {
            reader: SliceReader { slice: &wire },
            config: Configuration { limit: Some(1024) },
            bytes_read: 0,
        };
        assert!(matches!(
            decode_vec_with(&mut dec, dec_hash),
            Err(DecodeError::LimitExceeded)
        ));

        let mut wire2 = Vec::new();
        wire2.extend_from_slice(&2u64.to_le_bytes());
        wire2.push(1);
        let mut dec2 = DecoderImpl {
            reader: SliceReader { slice: &wire2 },
            config: Configuration { limit: None },
            bytes_read: 0,
        };
        fn dec_arc<R: Reader>(
            d: &mut DecoderImpl<R, Configuration>,
        ) -> Result<Arc<BlockPayload>, DecodeError> {
            let mut b = [0u8; 1];
            d.reader.read(&mut b)?;
            Ok(Arc::new(BlockPayload(vec![b[0]])))
        }
        assert!(matches!(
            decode_vec_with(&mut dec2, dec_arc),
            Err(DecodeError::UnexpectedEnd { additional: 1 })
        ));
    }
}
