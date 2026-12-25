//! Reads votes, prints the status and both sets after each.
#![forbid(unsafe_code)]
use exchange::{
    action_wire::user::nested::global::GlobalVote, global_actions::GlobalActionError,
    orchestrator::Exchange,
};
use node115_staking::{EpochSnapshot, SnapshotStore, ValidatorEntry};
use std::io::{self, BufRead};

fn bytes<const N: usize>(text: &str) -> [u8; N] {
    assert_eq!(text.len(), 2 * N);
    std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..][..2], 16).unwrap())
}

fn show<'a>(set: impl ExactSizeIterator<Item = &'a [u8]>) {
    print!(" {}", set.len());
    for member in set {
        print!(" ");
        member.iter().for_each(|byte| print!("{byte:02x}"));
    }
}

fn main() {
    let mut ex = Exchange::new();
    let mut snapshots = SnapshotStore::new(11);
    let entry = ValidatorEntry { key: [1; 32], signer: [1; 20], stake: 1, hot_address: [0; 20] };
    snapshots.insert_snapshot(EpochSnapshot { epoch: 11, entries: vec![entry] });
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let [reset, chain, direct, signer, word, on, member] =
            line.split(' ').collect::<Vec<_>>().try_into().unwrap();
        if reset == "1" {
            ex = Exchange::new();
        }
        let (chain, on) = (chain.parse().unwrap(), on == "1");
        let vote = match word {
            "68" => GlobalVote::Z((bytes(member), on)),
            "69" => GlobalVote::aa((bytes::<4>(member).into(), on)),
            _ => panic!("{word}"),
        };
        assert_eq!(vote.selector().index() + 20, word.parse::<u8>().unwrap());
        let name = |_| -> &[u8] { unreachable!() };
        let outcome = if direct == "1" {
            ex.apply_global(chain, &vote, name).map(|_| true)
        } else {
            ex.vote_global_action(chain, &snapshots, bytes(signer), &vote, name)
        };
        let (status, decided) = match outcome {
            Ok(decided) => (0x1a2, decided),
            Err(GlobalActionError::Rejected { status, .. }) => (status, false),
            Err(error) => (error.status().unwrap(), false),
        };
        print!("{status} {} {}", decided as u8, !ex.global_votes.is_empty() as u8);
        show(ex.global_settings.disabled_validators.iter().map(|key| &key[..]));
        let ips: Vec<_> = ex.global_settings.disabled_node_ips.iter().map(|ip| ip.octets()).collect();
        show(ips.iter().map(|ip| &ip[..]));
        println!();
    }
}
