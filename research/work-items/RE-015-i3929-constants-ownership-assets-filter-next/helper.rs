// SPDX-License-Identifier: MIT
// Independently authored, explicit representation; domain names remain unknown.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Item { pub key: u64, pub kind: u32, pub bytes: [u8;60] }
#[repr(C)]
pub struct Cursor { pub words: [usize;9] }
#[repr(C)]
pub struct Pair { pub key: *const u64, pub payload: *const u8 }
unsafe extern "C-unwind" { fn tree_next(state: *mut Cursor) -> Pair; }

/// Two pending contiguous runs of 72-byte records. A consumed run is exchanged
/// with the other run, including on exhaustion, matching the observable state.
unsafe fn run_next(state: *mut Cursor) -> Pair {
    unsafe {
        let s=&mut (*state).words;
        if s[1]==s[2] {
            s.swap(1,3);
            s.swap(2,4);
            if s[1]==s[2] { return Pair {key:core::ptr::null(),payload:8usize as *const u8}; }
        }
        let current=s[1];
        s[1]=current.wrapping_add(72);
        Pair {key:current as *const u64,payload:current.wrapping_add(8) as *const u8}
    }
}

/// Requires valid cursor/input memory, aligned disjoint output and non-overflowing
/// slice ranges. Payload pointers from tree_next need not adjoin the key pointer.
/// tree_next is the already registered external iterator, not reimplemented here.
#[unsafe(no_mangle)]
pub unsafe extern "C-unwind" fn filtered_next(out:*mut Item,state:*mut Cursor,_context:*mut u8)->*mut Item {
    unsafe {
        loop {
            let pair=if (*state).words[0]==2 {run_next(state)} else {tree_next(state)};
            if pair.key.is_null() { (*out).kind=2; return out; }
            // The binary tests the quantity-like word before the optional tag.
            let quantity=pair.payload.add(16).cast::<u64>().read_unaligned();
            if quantity==0 {continue;}
            let kind=pair.payload.cast::<u32>().read_unaligned();
            if kind==2 {continue;}
            (*out).key=pair.key.read();
            (*out).kind=kind;
            core::ptr::copy_nonoverlapping(pair.payload.add(4),(*out).bytes.as_mut_ptr(),60);
            return out;
        }
    }
}
