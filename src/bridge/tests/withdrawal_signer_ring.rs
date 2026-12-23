use bridge::finalized_withdrawal::withdrawal_signer_image;
use node115_staking::{EpochSnapshot, SnapshotStore, ValidatorEntry};

#[test]
fn duplicate_signers_across_epochs() {
    let high = 1u64 << 63;
    for epoch in [
        0,
        1,
        high - 1,
        high,
        high + 1,
        high + 2,
        u64::MAX - 1,
        u64::MAX,
    ] {
        let mut history = SnapshotStore::new(epoch);
        for (n, epoch) in [1, high - 1, high + 1, u64::MAX].into_iter().enumerate() {
            let entries = (0u8..5)
                .map(|index| {
                    let mut key = [0x81; 32];
                    key[0] = n as u8;
                    key[31] = index;
                    let mut signer = [0x53; 20];
                    signer[19] = [0, 1, 0, 2, 0][index as usize];
                    ValidatorEntry {
                        key,
                        signer,
                        stake: 1,
                        hot_address: [index; 20],
                    }
                })
                .collect();
            history.insert_snapshot(EpochSnapshot { epoch, entries });
        }
        for suffix in 0..4 {
            let mut signer = [0x53; 20];
            signer[19] = suffix;
            let image = withdrawal_signer_image(&history, &signer, [0xcc; 112]);
            let status = u16::from_le_bytes([image[0], image[1]]);
            if history.snapshot_for_epoch(epoch).is_err() {
                assert_eq!(status, 155);
                assert_eq!(image[8..16], [0; 8]);
            } else if suffix == 3 {
                assert_eq!(status, 43);
            } else {
                assert_eq!(status, 418);
                assert_eq!(image[33], [4, 1, 3][suffix as usize]);
            }
            println!("image {image:02x?}");
        }
    }
}
