use bincode_fork::*;
use std::sync::Arc;
type D<'a> = DecoderImpl<SliceReader<'a>, Configuration>;
type R<T> = Result<T, DecodeError>;
use data::Block;
pub struct Client(pub Arc<Block>, pub Arc<Vec<Attachment>>);
pub struct Entry(pub Client);
// Only the ABI is modeled here. The block decoder remains unresolved.
extern "Rust" {
    fn decode_block(d: &mut D) -> R<Block>;
}
#[inline(never)]
pub fn block(d: &mut D) -> R<Block> {
    // SAFETY: the external Rust declaration requires the same decoder and block layout.
    unsafe { decode_block(d) }
}
// The build includes RE-008 attachment definitions before this module.
mod vecs {
    use super::*;
    #[inline(never)]
    pub fn read_vec<T>(d: &mut D, read: fn(&mut D) -> R<T>) -> R<Vec<T>> {
        let n = usize::decode(d)?;
        let stride = std::mem::size_of::<T>();
        if d.config.limit().is_some() {
            d.claim_bytes_read(n.checked_mul(stride).ok_or(DecodeError::LimitExceeded)?)?;
        }
        let mut rows = Vec::with_capacity(n.min((1 << 20) / stride));
        for _ in 0..n {
            if d.config.limit().is_some() {
                d.bytes_read -= stride;
            }
            rows.push(read(d)?);
        }
        Ok(rows)
    }
}
use vecs::*;
#[inline]
fn first(d: &mut D) -> R<Arc<Block>> {
    Ok(block(d)?.into())
}
#[cfg(not(inline_vector))]
mod second {
    use super::*;
    pub fn second(d: &mut D) -> R<Arc<Vec<Attachment>>> {
        Ok(read_vec(d, attach)?.into())
    }
}
#[cfg(not(inline_vector))]
use second::*;
#[cfg(inline_vector)]
#[inline]
fn second(d: &mut D) -> R<Arc<Vec<Attachment>>> {
    Ok(read_vec(d, attach)?.into())
}

#[inline(never)]
pub fn client(d: &mut D) -> R<Client> {
    Ok(Client(first(d)?, second(d)?))
}
#[inline(never)]
pub fn adapter(d: &mut D) -> R<Entry> {
    Ok(Entry(client(d)?))
}
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[inline(never)]
fn tail_probe(a: u64) -> u64 {
    std::hint::black_box(a).wrapping_mul(3)
}
fn main() {
    std::hint::black_box(tail_probe as fn(u64) -> u64);
    std::hint::black_box((
        std::ptr::drop_in_place::<Block> as *const (),
        adapter as *const (),
        client as *const (),
        read_vec::<Attachment> as *const (),
        blob as *const (),
        byte as *const (),
    ));
}
