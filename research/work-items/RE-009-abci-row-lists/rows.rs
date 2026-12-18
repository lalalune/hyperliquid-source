use rayon::prelude::*;
use std::collections::LinkedList;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Address = [u8; 20];
#[repr(C)]
pub struct Detail([u64; 4], Vec<u8>, [u64; 11]);
#[repr(C)]
pub struct Data(Vec<Detail>, [u64; 11]);
#[repr(C)]
pub struct Row(Address, Data);
const _: () = assert!(size_of::<Row>() == 136 && size_of::<Detail>() == 144);
#[unsafe(no_mangle)]
pub fn project(v: Vec<Address>, ctx: &u64, f: fn(&u64, Address) -> Data) -> LinkedList<Vec<Row>> {
    v.into_par_iter()
        .map(move |a| Row(a, f(ctx, a)))
        .collect_vec_list()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(value: &u64, a: Address) -> Data {
        Data(vec![Detail([*value; 4], vec![a[0]], [0; 11])], [0; 11])
    }

    #[test]
    fn lengths_and_order() {
        for n in [0, 1, 2, 257] {
            let input = (0..n).map(|i| [i as u8; 20]).collect::<Vec<_>>();
            let rows = project(input.clone(), &7, payload);
            assert_eq!(rows.len(), usize::from(n != 0));
            assert_eq!(rows.iter().map(Vec::len).sum::<usize>(), n);
            for (row, key) in rows.into_iter().flatten().zip(input) {
                assert_eq!(row.0, key);
                assert_eq!(row.1.0[0].0[0], 7);
                assert_eq!(row.1.0[0].1, vec![key[0]]);
            }
        }
    }

    #[test]
    fn partial_collection_unwinds() {
        let result = std::panic::catch_unwind(|| {
            project(vec![[1; 20], [2; 20]], &9, |ctx, key| {
                assert_ne!(key[0], 2);
                payload(ctx, key)
            })
        });
        assert!(result.is_err());
    }
}
