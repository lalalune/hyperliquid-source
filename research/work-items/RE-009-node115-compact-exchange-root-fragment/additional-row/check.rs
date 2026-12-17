mod row;

use node115_abci::abci_hash::{
    compact_exchange::compact_exchange_rows, compute_reduction_tree_root, encode_reduction_tree,
};
use std::io::{self, Read};

fn main() -> io::Result<()> {
    let mut image = [0; 0x42c8];
    io::stdin().read_exact(&mut image)?;
    let before = compact_exchange_rows(&image, 41).unwrap();
    assert!(before.iter().all(|r| r.index != 26));
    println!("{:?}", before.iter().map(|r| r.index).collect::<Vec<_>>());

    let rows = [row::account_value_row(&image)];
    let encoded = encode_reduction_tree(&rows).unwrap();
    let digest = compute_reduction_tree_root(&rows).unwrap();
    for bytes in [encoded.as_slice(), &digest] {
        for byte in bytes {
            print!("{byte:02x}");
        }
        println!();
    }
    Ok(())
}
