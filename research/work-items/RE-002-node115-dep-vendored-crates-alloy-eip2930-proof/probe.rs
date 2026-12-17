// MIT. Public type and RLP implementations from the repository's Alloy trees.
use alloy_eip2930::{AccessList, AccessListItem};
use alloy_rlp::Encodable;

#[no_mangle]
pub fn list_length(list: &AccessList) -> usize {
    list.length()
}

fn main() {
    println!("stride={}", std::mem::size_of::<AccessListItem>());
    for counts in [
        vec![],
        vec![0],
        vec![1],
        vec![2],
        vec![7],
        vec![8],
        vec![0, 1, 2],
    ] {
        let list = AccessList(
            counts
                .iter()
                .map(|&n| AccessListItem {
                    address: Default::default(),
                    storage_keys: vec![Default::default(); n],
                })
                .collect(),
        );
        let mut bytes = Vec::new();
        list.encode(&mut bytes);
        assert_eq!(bytes.len(), list_length(&list));
        println!("{counts:?} bytes={}", bytes.len());
    }
}
