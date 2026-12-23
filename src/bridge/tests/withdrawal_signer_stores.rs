use bridge::finalized_withdrawal::withdrawal_signer_image;
use bridge::state::{withdrawal_entry, WithdrawalLookupError};
use node115_staking::{EpochSnapshot, SnapshotStore, ValidatorEntry};

#[test]
fn signer_stores() {
    let mut history = SnapshotStore::new(7);
    history.insert_snapshot(EpochSnapshot {
        epoch: 7,
        entries: vec![ValidatorEntry {
            key: std::array::from_fn(|i| i as u8),
            signer: [4; 20],
            hot_address: [5; 20],
            stake: 1,
        }],
    });
    for (epoch, address, tag) in [(0x1_0000_0007, 4, 0x9b_u16), (7, 5, 0x2b), (7, 4, 0x1a2)] {
        history.active_epoch = epoch;
        for seed in [0x80, 0xff] {
            let scratch = std::array::from_fn(|i| seed ^ i as u8);
            let image = withdrawal_signer_image(&history, &[address; 20], scratch);
            let mut expected = scratch;
            expected[..2].copy_from_slice(&tag.to_le_bytes());
            match tag {
                0x9b => expected[8..16].fill(0),
                0x1a2 => {
                    expected[2..34].copy_from_slice(&std::array::from_fn::<_, 32, _>(|i| i as u8))
                }
                _ => {}
            }
            assert_eq!(image, expected);
            let result = withdrawal_entry(1, || image);
            if tag == 0x1a2 {
                assert_eq!(result.unwrap(), std::array::from_fn(|i| i as u8));
            } else {
                let mut output = [0; 112];
                WithdrawalLookupError::Entry(result.unwrap_err()).write_result(&mut output);
                assert_eq!(output, expected);
            }
            println!("helper {image:02x?}");
        }
    }
}
