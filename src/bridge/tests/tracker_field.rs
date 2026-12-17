use bridge::tracker_field::{TrackerField, TrackerWriter};

#[derive(Default)]
struct Writer {
    mode: u8,
    key_result: (u64, u64),
    keys: Vec<&'static str>,
    maps: Vec<u64>,
}

impl TrackerWriter for Writer {
    type Map = u64;
    fn mode(&self) -> u8 {
        self.mode
    }
    fn write_key(&mut self, name: &'static str) -> (u64, u64) {
        self.keys.push(name);
        self.key_result
    }
    fn write_map(&mut self, result: &mut [u64; 3], map: &u64) {
        self.maps.push(*map);
        *result = [(1 << 63) + 1, 0x55, *map];
    }
}

#[test]
fn outlined_tracker_key_and_map_results_are_distinct() {
    use TrackerField::*;
    for (field, name) in [
        (WithdrawalSignatures, "withdrawal_signatures"),
        (WithdrawalFinalizedVotes, "withdrawal_finalized_votes"),
        (FinishedWithdrawalToTime, "finished_withdrawal_to_time"),
        (ValidatorSetSignatures, "validator_set_signatures"),
        (ValidatorSetFinalizedVotes, "validator_set_finalized_votes"),
    ] {
        for mode in [0, 1, 2, 255] {
            for tag in [0, 1, 2] {
                let mut writer = Writer {
                    mode,
                    key_result: (tag, u64::MAX),
                    ..Writer::default()
                };
                let mut result = [0; 3];
                field.write(&mut result, &mut writer, &0x1234);
                if mode == 0 {
                    assert!(writer.keys.is_empty());
                } else {
                    assert_eq!(writer.keys, [name]);
                }
                if mode != 0 && tag != 2 {
                    assert!(writer.maps.is_empty());
                    assert_eq!(result, [1 << 63, tag, u64::MAX]);
                } else {
                    assert_eq!(writer.maps, [0x1234]);
                    assert_eq!(result, [(1 << 63) + 1, 0x55, 0x1234]);
                }
            }
        }
    }
}
