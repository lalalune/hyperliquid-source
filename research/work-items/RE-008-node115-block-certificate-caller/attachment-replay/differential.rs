//! Compare the safe model with the two independently built Rust objects.
//! No target bytes are linked. The storage callback only records arguments.
#[path = "../../../../src/node115-certificate-caller/src/owners.rs"]
mod owners;
use owners::*;
use std::sync::{
    atomic::{AtomicUsize, Ordering::Relaxed},
    Mutex,
};

#[repr(C)]
struct Header<T> {
    strong: AtomicUsize,
    weak: AtomicUsize,
    capacity: usize,
    data: *mut T,
    len: usize,
}

#[repr(C)]
struct Entry([u8; 32], *mut Header<u8>);

static LOG: Mutex<Vec<(u64, usize, i32)>> = Mutex::new(Vec::new());

#[no_mangle]
extern "C" fn free_storage(ptr: *mut u8, size: usize, flags: i32) {
    LOG.lock().unwrap().push((ptr as u64, size, flags));
}

extern "Rust" {
    fn release_entries(slot: &*mut Header<Entry>);
}

fn run(indices: &[usize], mask: usize) {
    let bit = |n: usize| (mask >> n) & 1;
    let mut buffers = [[0u8; 17]; 2];
    let mut children: [_; 2] = std::array::from_fn(|i| Header {
        strong: (indices.iter().filter(|&&j| j == i).count() + bit(i))
            .max(1)
            .into(),
        weak: (1 + bit(i + 2)).into(),
        capacity: bit(i + 4) * 17,
        data: buffers[i].as_mut_ptr(),
        len: 0,
    });
    let mut pool = children.each_mut().map(|child| AttachmentBytes {
        owner: OwnerSnapshot {
            address: std::ptr::from_mut(child) as u64,
            strong: child.strong.load(Relaxed) as u64,
            weak: child.weak.load(Relaxed) as u64,
        },
        data: child.data as u64,
        capacity: child.capacity,
    });
    let base = children.as_mut_ptr();
    let mut entries = Vec::with_capacity(indices.len() + bit(6));
    for &i in indices {
        entries.push(Entry([0; 32], base.wrapping_add(i)));
    }
    let mut outer = Header {
        strong: 0.into(),
        weak: (1 + bit(7)).into(),
        capacity: entries.capacity(),
        data: entries.as_mut_ptr(),
        len: entries.len(),
    };
    let mut owners = [
        OwnerSnapshot {
            address: 8,
            strong: 2,
            weak: 1,
        },
        OwnerSnapshot {
            address: std::ptr::from_mut(&mut outer) as u64,
            strong: 1,
            weak: 1 + bit(7) as u64,
        },
    ];
    let mut list = AttachmentList {
        data: outer.data as u64,
        capacity: outer.capacity,
        entries: indices,
        pool: &mut pool,
    };
    let mut out = [0; 72];
    let mut expected = Vec::new();
    list.adapt(&mut out, &[27; 72], &mut owners, |event| match event {
        OwnerEvent::Storage { address, size } => expected.push((address, size, 0)),
        _ => panic!(),
    });
    assert_eq!(out, [27; 72]);
    // The Rust ABI object starts immediately after the final outer decrement.
    unsafe {
        release_entries(&std::ptr::from_mut(&mut outer));
    }
    let actual = std::mem::take(&mut *LOG.lock().unwrap());
    assert_eq!(actual, expected, "{indices:?} {mask}");
    assert_eq!(outer.weak.load(Relaxed) as u64, owners[1].weak);
    for (child, snap) in children.iter().zip(pool) {
        assert_eq!(child.strong.load(Relaxed) as u64, snap.owner.strong);
        assert_eq!(child.weak.load(Relaxed) as u64, snap.owner.weak);
    }
}
fn main() {
    for mask in 0..256 {
        for seq in 1usize..32 {
            let indices: Vec<_> = (0..seq.ilog2()).map(|i| (seq >> i) & 1).collect();
            run(&indices, mask);
        }
    }
    println!("7936 cases passed, all ordered storage arguments and weak/child strong counts");
}
