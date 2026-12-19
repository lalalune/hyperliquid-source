//! Node #115, 0x2cd8270. A layout probe for the live TCP greeting writer.
use bincode_fork::EncodeError;
use net_utils::gossip::{BroadcastGroup, TcpGreeting, TcpId};

#[repr(C)]
pub struct Writer {
    pub config: [usize; 2],
    pub bytes: Vec<u8>,
}

impl Writer {
    pub fn append(&mut self, value: &TcpGreeting) -> Result<(), EncodeError> {
        // SAFETY: this borrow is exclusive and the two argument slots live
        // through the call. No buffer pointer escapes.
        unsafe { write_greeting(&value, self) }
    }
}

// The caller passes the address of a stack slot containing a reference.
// A pointer at this boundary lets rustc reload capacity after the first
// store. The shorter borrow in append_tags permits reuse across the next.
#[inline(never)]
#[no_mangle]
unsafe fn write_greeting(value: &&TcpGreeting, writer: *mut Writer) -> Result<(), EncodeError> {
    // SAFETY: the caller supplies exclusive access to an initialized writer.
    let bytes = unsafe { &mut (*writer).bytes };
    let flag = u8::from(value.send_abci);
    bytes.reserve(1);
    let data = bytes.as_mut_ptr();
    let len = bytes.len();
    // SAFETY: reserve returned normally, so len < capacity. Publish each
    // initialized byte before the next operation that may grow the buffer.
    unsafe {
        data.add(len).write(flag);
        bytes.set_len(len + 1);
    }
    let group = match value.broadcast_group {
        BroadcastGroup::Default => 0,
        BroadcastGroup::SplitClientBlocks => 1,
    };
    let TcpId::Live = value.id;
    // SAFETY: set_len did not reallocate, so data still names this buffer.
    unsafe { append_tags(group, bytes, data) };
    Ok(())
}

// The caller supplies the current buffer base. Refresh it on every possible
// growth edge, without reserving both tags in advance.
unsafe fn append_tags(group: u8, bytes: &mut Vec<u8>, data: *mut u8) {
    let cap = bytes.capacity();
    let len = bytes.len();
    let (len, cap, data) = if cap == len {
        std::hint::cold_path();
        bytes.reserve(1);
        (bytes.len(), bytes.capacity(), bytes.as_mut_ptr())
    } else {
        (len, cap, data)
    };
    // SAFETY: either path gives a live allocation with a spare slot at len.
    unsafe {
        data.add(len).write(group);
        bytes.set_len(len + 1);
    }

    let data = if cap == bytes.len() {
        std::hint::cold_path();
        bytes.reserve(1);
        bytes.as_mut_ptr()
    } else {
        data
    };
    let len = bytes.len();
    // SAFETY: the refreshed capacity covers the live ID at the new length.
    unsafe {
        data.add(len).write(0);
        bytes.set_len(len + 1);
    }
}

// Keep the shared RawVec reserve helper generic across zero-sized, byte and
// large elements. Only the byte writer contributes a new comparison.
pub fn reserve_units(v: &mut Vec<()>, n: usize) {
    v.reserve(n)
}

pub fn reserve_blocks(v: &mut Vec<[u64; 256]>, n: usize) {
    v.reserve(n)
}
