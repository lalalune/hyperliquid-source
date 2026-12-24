//! #115 0x57bbfd0, including noncanonical action tags as width controls.
use node115_consensus::voting::{
    BatchMeta, HotStuffVoteState,
    add_tx::{TxAction, fast_path_word, secondary_eligible},
};

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-008-i3926-pair23-A-mempool/admission.tsv");

fn actions(text: &str) -> Vec<TxAction> {
    if text == "-" {
        return Vec::new();
    }
    text.split(',')
        .map(|item| {
            let mut parts = item.split('/');
            let kind = u64::from_str_radix(parts.next().unwrap(), 16).unwrap();
            let subtype = u8::from_str_radix(parts.next().unwrap(), 16).unwrap();
            let word_38 = u64::from_str_radix(parts.next().unwrap(), 16).unwrap();
            assert_eq!(parts.next(), None);
            TxAction {
                kind,
                subtype,
                list_len: 0,
                word_38,
            }
        })
        .collect()
}

#[test]
fn compare_both_broadcaster_sets_with_node_115() {
    let address = [0x71; 20];
    let mut count = 0;
    for row in VECTORS.lines().skip(1) {
        let fields: Vec<_> = row.split('\t').collect();
        assert_eq!(fields.len(), 5);
        let mut state = HotStuffVoteState::default();
        state.allowed_broadcasters.insert([0x70; 20]);
        state.restricted_broadcasters.insert([0x70; 20]);
        if fields[0] == "1" {
            state.allowed_broadcasters.insert(address);
        }
        if fields[1] == "1" {
            state.restricted_broadcasters.insert(address);
        }
        state.broadcaster_fast_path = (fields[2] == "1").then_some(7);
        let items = actions(fields[3]);
        let meta = BatchMeta {
            nonce: 0,
            broadcaster: address,
            arrival: None,
            weight: 0,
            fast_path: fast_path_word(&items),
            secondary_eligible: secondary_eligible(&items),
        };
        let result = if state.broadcaster_admitted(&meta) {
            46
        } else {
            38
        };
        assert_eq!(result, fields[4].parse::<u8>().unwrap(), "{row}");
        count += 1;
    }
    assert_eq!(count, 594);
}
