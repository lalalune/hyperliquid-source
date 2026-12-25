use bridge::finalized_withdrawal::withdrawal_signer_image;
use node115_staking::{EpochSnapshot, SnapshotStore, ValidatorEntry};

#[test]
fn signer_at_every_tree_position() {
    for duplicate in [false, true] {
        let mut history = SnapshotStore::new(9);
        let entries = (0u8..71)
            .map(|i| {
                let mut signer = [0x79; 20];
                signer[19] = if duplicate && matches!(i, 0 | 5 | 35 | 41 | 70) {
                    0
                } else {
                    i
                };
                let mut key = [0x27; 32];
                key[15] = i;
                key[31] = !i;
                ValidatorEntry {
                    key,
                    signer,
                    hot_address: [0; 20],
                    stake: 1,
                }
            })
            .collect();
        history.insert_snapshot(EpochSnapshot { epoch: 9, entries });
        for i in 0u8..=71 {
            let mut address = [0x79; 20];
            address[19] = i;
            let image = withdrawal_signer_image(&history, &address, [0xab; 112]);
            if i == 71 || (duplicate && matches!(i, 5 | 35 | 41 | 70)) {
                assert_eq!(image[..2], [43, 0]);
                assert_eq!(image[2..], [0xab; 110]);
            } else {
                let winner = if duplicate && i == 0 { 70 } else { i };
                assert_eq!(image[..2], [0xa2, 1]);
                assert_eq!((image[17], image[33]), (winner, !winner));
            }
            println!("image {image:02x?}");
        }
    }
}
