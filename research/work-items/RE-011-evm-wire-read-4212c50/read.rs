//! RE-011. EvmBlockWire decoder and checked admission boundary. MIT.
//! The callee declarations below are for object comparison only.
use rethp::Bytes;
use rmp_serde::decode::Error;
use std::mem::ManuallyDrop;

// The leading Option supplies the unused tag for a decoder error.
// The rest of the header only constrains size, alignment and drop.
#[repr(C)]
pub struct Header {
    base_fee: Option<u64>,
    blob_gas_used: Option<u64>,
    excess_blob_gas: Option<u64>,
    slot_number: Option<u64>,
    extra: Bytes,
    remaining: [u64; 84],
}
#[repr(C)]
pub struct Wire {
    header: Header,
    hash: [u8; 32],
    body: hlevm::BlockBodyWire,
}
#[repr(C)]
pub struct Block {
    header: Header,
    hash: once_cell::sync::OnceCell<[u8; 32]>,
    body: hlevm::BlockBody,
}
#[repr(C, align(16))]
pub struct Invalid {
    code: u16,
    payload: [u8; 110],
}
pub struct Reader(pub usize);
type Parsed = Result<ManuallyDrop<Wire>, Error>;

unsafe extern "Rust" {
    safe fn parse(r: &mut Reader, name: &'static str, variants: &'static [&'static str]) -> Parsed;
    // Consumes the wire record via its existing stack slot on both paths.
    safe fn admit(w: &mut ManuallyDrop<Wire>) -> Result<Block, Invalid>;
    safe fn custom(i: Invalid) -> Error;
}

#[inline(never)]
fn decode(r: &mut Reader, name: &'static str, variants: &'static [&'static str]) -> Parsed {
    parse(r, name, variants)
}

#[inline(never)]
#[cold]
fn message(i: Invalid) -> Error {
    custom(i)
}

#[no_mangle]
pub fn read_block(r: &mut Reader) -> Result<Block, Error> {
    let mut result = decode(r, "EvmBlockWire", &["Reth115"]);
    match result {
        Err(e) => Err(e),
        Ok(ref mut wire) => admit(wire).map_err(message),
    }
}

// Preserve the generic enum parser ABI for users with other names.
#[no_mangle]
pub fn other(r: &mut Reader, name: &'static str, variants: &'static [&'static str]) -> Parsed {
    decode(r, name, variants)
}

const _: () = {
    assert!(size_of::<Parsed>() == 0x368);
    assert!(size_of::<Block>() == 0x378);
    assert!(size_of::<Invalid>() == 112);
    assert!(size_of::<Error>() == 32);
};
