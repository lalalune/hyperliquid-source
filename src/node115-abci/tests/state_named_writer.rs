//! The state-file readers of Exchange fields 3, 6, 18, 48, 53 and 56 to 58 beside the
//! strict decoder of the #115 writer's own spelling (`named_checkpoint_typed`).
//! The strict decoder must never take a value that #115 refuses, and the
//! readers must take what the #115 writer emits, with the same meaning.

use node115_abci::state::named_checkpoint::{CheckpointField, encode_named_checkpoint};
use node115_abci::state::named_checkpoint_typed::decode_named_checkpoint;
use node115_abci::state::state_accounts::read_accounts;
use node115_abci::state::state_file::read_state_file;
use node115_abci::state::state_misc::read_misc;
use node115_abci::state::state_records::User;
use node115_abci::state::state_votes::{Votes, read_votes};

const WRITTEN: [&[u8]; 2] = [
    include_bytes!(
        "../../../research/work-items/RE-009-node115-abci-named-checkpoint/populated.rmp"
    ),
    include_bytes!(
        "../../../research/work-items/RE-009-node115-abci-named-checkpoint/alternate.rmp"
    ),
];
const RECORDS: [&str; 3] = [
    include_str!("../../../research/work-items/RE-012-i11358-state-file-accounts/records.tsv"),
    include_str!("../../../research/work-items/RE-012-i11358-state-file-votes/records.tsv"),
    include_str!("../../../research/work-items/RE-012-i11358-state-file-misc/records.tsv"),
];

/// Inputs of fields 56 and 57 interpreted by another packet.
const TAKEN: &str =
    include_str!("../../../research/work-items/RE-009-node115-abci-vote-checkpoint/variants.tsv");
const REFUSED: &str =
    include_str!("../../../research/work-items/RE-009-node115-abci-vote-checkpoint/refused.tsv");

fn hex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// `file` with the value of Exchange field `slot` replaced.
fn replace(file: &[u8], slot: usize, value: &[u8]) -> Vec<u8> {
    let state = read_state_file(file).unwrap();
    encode_named_checkpoint(|field, out| {
        out.extend_from_slice(match field {
            CheckpointField::Exchange { slot: s, .. } if s == slot => value,
            CheckpointField::Exchange { slot: s, .. } => state.exchange.fields[s].unwrap(),
            CheckpointField::Locus { index, .. } => state.locus.fields[index].unwrap(),
        });
        Ok::<(), ()>(())
    })
    .unwrap()
}

#[test]
fn the_strict_decoder_takes_none_of_the_recorded_spellings() {
    let (mut accepted, mut both, mut wrong) = (0, 0, 0);
    // every accepted value, and one in eight of the refused ones for time
    for (i, line) in RECORDS.iter().flat_map(|r| r.lines().skip(1)).enumerate() {
        let c: Vec<&str> = line.split('\t').collect();
        if c[3] != "ok" && i % 8 != 0 {
            continue;
        }
        let file = replace(WRITTEN[1], c[0].parse().unwrap(), &hex(c[2]));
        let strict = decode_named_checkpoint(&file).is_ok();
        accepted += usize::from(c[3] == "ok");
        both += usize::from(strict && c[3] == "ok");
        wrong += usize::from(strict && c[3] != "ok");
    }
    // `both` counts values the two decoders share; none is taken against #115
    assert_eq!((accepted, both, wrong), (6583, 0, 0));
}

#[test]
fn signature_trackers_of_another_packet_agree() {
    let read = |index: usize, value: &str| {
        let mut votes = Votes::default();
        let bytes = hex(value);
        match votes.set(index, &bytes) {
            Ok(used) if used == bytes.len() => votes.code(index),
            _ => None,
        }
    };
    let rows = |text: &'static str| {
        text.lines()
            .skip(1)
            .map(|line| line.split('\t').collect::<Vec<_>>())
            .filter(|c| c[1] == "56" || c[1] == "57")
    };
    let (mut taken, mut refused) = (0, 0);
    for c in rows(TAKEN) {
        let index = c[1].parse().unwrap();
        let value = read(index, c[2]).unwrap_or_else(|| panic!("{} refused", c[0]));
        // the writer's bytes for this value carry the same value
        assert_eq!(read(index, c[3]), Some(value), "{}", c[0]);
        taken += 1;
    }
    for c in rows(REFUSED) {
        assert_eq!(read(c[1].parse().unwrap(), c[2]), None, "{}", c[0]);
        refused += 1;
    }
    assert_eq!((taken, refused), (2, 20));
}

#[test]
fn values_of_the_writer_are_read_with_the_same_meaning() {
    for file in WRITTEN {
        let strict = decode_named_checkpoint(file).unwrap();
        let state = read_state_file(file).unwrap();
        let accounts = read_accounts(&state).unwrap();
        assert_eq!(accounts.count(), 4);
        assert_eq!(read_votes(&state).unwrap().count(), 3);

        let (a, b) = (accounts.agent_tracker.unwrap(), strict.agent_tracker);
        assert_eq!(a.agent_to_user.0, b.agent_to_user.0);
        let main = |u: &User| a.user_to_main_agent.get(u).unwrap();
        assert_eq!(a.user_to_main_agent.0.len(), b.user_to_main_agent.0.len());
        for (user, agent) in &b.user_to_main_agent.0 {
            assert_eq!(main(user).address, agent.address);
            assert_eq!(main(user).valid_until, agent.valid_until);
        }
        assert_eq!(
            a.address_to_nonce_set.0.len(),
            b.address_to_nonce_set.0.len()
        );
        for (user, nonces) in &b.address_to_nonce_set.0 {
            let read = &a.address_to_nonce_set.get(user).unwrap().0;
            assert!(read.iter().eq(nonces.iter()));
        }

        let (a, b) = (
            accounts.sub_account_tracker.unwrap(),
            strict.sub_account_tracker,
        );
        assert_eq!(a.sub_account_to_master.0, b.sub_account_to_master.0);

        let (a, b) = (
            accounts.spot_twap_tracker.unwrap(),
            strict.spot_twap_tracker,
        );
        let heap = |k: &node115_abci::state::state_accounts::TwapHeapKey| {
            (k.next_slice_time, k.user, k.twap_id)
        };
        assert!(
            a.running_heap
                .0
                .iter()
                .map(heap)
                .eq(b
                    .running_heap
                    .0
                    .iter()
                    .map(|k| (k.next_slice_time, k.user, k.twap_id)))
        );

        let (a, b) = (
            accounts.validator_l1_stream_tracker.unwrap(),
            strict.validator_l1_stream_tracker.risk_free_rate,
        );
        assert_eq!((a.m, a.b), (b.median, b.bucket));

        let (a, b) = (read_misc(&state).unwrap().unwrap(), strict.msc);
        assert_eq!((a.tde, a.tce, a.i, a.mtpt), (b.tde, b.tce, b.i, b.mtpt));
        assert_eq!(a.aci, b.aci);
        assert_eq!(a.sgd.map(|s| s.0), b.sgd.map(|s| s.to_bits()));
        assert!(a.sre.iter().map(|u| u.0).eq(b.sre.iter().copied()));
    }
}
