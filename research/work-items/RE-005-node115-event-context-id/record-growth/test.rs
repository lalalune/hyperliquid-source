extern crate ledger;
use ledger::{append, Entry};
fn row(i: usize) -> [u8; 248] {
    std::array::from_fn(|j| (i * 31 + j * 17) as u8)
}
fn main() {
    assert_eq!((size_of::<Entry>(), align_of::<Entry>()), (248, 8));
    let mut count = 0;
    for initial in [0, 1, 2, 3, 4, 5, 17, 63] {
        let mut v = Vec::with_capacity(initial);
        let mut cap = initial;
        for i in 0..130 {
            let ptr = v.as_ptr();
            append(&mut v, Entry(row(i)));
            if i == cap {
                cap = (cap * 2).max(4);
            } else {
                assert_eq!(ptr, v.as_ptr());
            }
            assert_eq!((v.len(), v.capacity()), (i + 1, cap));
            for (j, item) in v.iter().enumerate() {
                assert_eq!(item.0, row(j));
            }
            count += 1;
        }
    }
    println!("PASS {count} appends, capacity, pointer stability with spare capacity and all prior bytes");
}
