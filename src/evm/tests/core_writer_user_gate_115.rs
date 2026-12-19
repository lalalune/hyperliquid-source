//! Replays research/work-items/RE-011-i3918-corewriter-user-gate/gate.tsv (node #115 0x38bf120 with its
//! three user checks run as real code) against `evm::core_writer_gate`.
use evm::core_writer_gate::{core_writer_user_gate, CoreWriterUserRefusal, CoreWriterUserState};

struct Flags {
    msig: bool,
    known: bool,
    vault: bool,
}

impl CoreWriterUserState for Flags {
    fn is_multi_sig(&self, _: &[u8; 20]) -> bool {
        self.msig
    }
    fn has_user_state(&self, _: &[u8; 20]) -> bool {
        self.known
    }
    fn is_vault(&self, _: &[u8; 20]) -> bool {
        self.vault
    }
}

#[test]
fn every_interpreted_gate_case_matches() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../research/work-items/RE-011-i3918-corewriter-user-gate/gate.tsv"
    );
    let text = std::fs::read_to_string(path).unwrap();
    let mut checked = 0;
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split('\t').collect();
        let parts: Vec<&str> = f[0].split('-').collect();
        // a<id>-<plain|msig>-<known|unknown>-<user|vault>-<form>; other rows are covered by gate.py.
        if parts.len() != 5 {
            continue;
        }
        let flags = Flags { msig: parts[1] == "msig", known: parts[2] == "known", vault: parts[3] == "vault" };
        let got = core_writer_user_gate(&flags, &[0x77; 20]);
        let reached = match got {
            Err(CoreWriterUserRefusal::MultiSigUser) => "3bf1e20>38f74f0",
            Err(CoreWriterUserRefusal::UnknownUser) => "3bf1e20>46dc450>38f74f0",
            Err(CoreWriterUserRefusal::VaultUser) => "3bf1e20>46dc450>3cb1c20>38f74f0",
            Ok(()) => "3bf1e20>46dc450>3cb1c20",
        };
        let outcome = if got.is_ok() { "pushed" } else { "dropped" };
        assert_eq!((f[2], f[3]), (outcome, reached), "{}", f[0]);
        checked += 1;
    }
    assert_eq!(checked, 112);
}
