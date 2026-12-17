use std::collections::BTreeSet;
type Address = [u8; 20];
#[repr(C)]
pub struct State {
    prefix: [u8; 0x180],
    restricted: BTreeSet<Address>,
    mid: [u8; 0x2f0 - 0x198],
    bypass: BTreeSet<Address>,
}
#[repr(C)]
pub struct Batch {
    rows: Vec<Row>,
    pad: u64,
    signer: Address,
}
#[repr(C)]
pub struct Row {
    head: [u8; 16],
    action: Action,
}
// Only the extremes of the nested tag range are needed for this layout.
#[repr(u64)]
pub enum Vote {
    First = 0,
    Last = 133,
}
#[repr(C)]
pub struct HashVote {
    pad: [u8; 32],
    height: u64,
}
// Unit variants reserve the unexamined discriminants in this layout probe.
pub enum Action {
    V0,
    V1,
    V2,
    V3,
    V4,
    V5,
    V6,
    V7,
    V8,
    V9,
    V10,
    V11,
    V12,
    V13,
    V14,
    V15,
    V16,
    V17,
    V18,
    V19,
    VoteGlobal(Vote, [u8; 336]),
    V21,
    V22,
    V23,
    V24,
    V25,
    V26,
    V27,
    V28,
    V29,
    V30,
    V31,
    V32,
    V33,
    V34,
    V35,
    V36,
    V37,
    V38,
    V39,
    V40,
    V41,
    V42,
    V43,
    V44,
    V45,
    V46,
    V47,
    V48,
    V49,
    V50,
    V51,
    V52,
    V53,
    V54,
    V55,
    V56,
    V57,
    V58,
    V59,
    CSigner(u8),
    V61,
    V62,
    V63,
    V64,
    V65,
    V66,
    V67,
    V68,
    V69,
    V70,
    V71,
    V72,
    V73,
    V74,
    V75,
    V76,
    V77,
    V78,
    V79,
    V80,
    V81,
    V82,
    V83,
    V84,
    V85,
    VoteL1Hash(HashVote),
    VoteAbciDigest,
}
#[cfg(not(test))]
unsafe extern "Rust" {
    fn is_signer(s: &State, chain: u8, address: &Address) -> bool;
}
#[unsafe(no_mangle)]
pub fn batch_gate(s: &State, chain: u8, b: &Batch, height: u64, mode: &bool) -> bool {
    if s.bypass.contains(&b.signer) {
        return true;
    }
    {
        let signer = b.signer;
        // External Rust ABI assumption for the signer-membership query.
        if !(unsafe { is_signer(s, chain, &b.signer) }) {
            return false;
        }
        if !*mode
            && !b.rows.is_empty()
            && b.rows
                .iter()
                .all(|r| matches!(&r.action, Action::VoteL1Hash(h) if h.height == height))
        {
            return true;
        }
        if s.restricted.contains(&signer) {
            return false;
        }
    }
    !b.rows.is_empty()
        && b.rows.iter().all(|r| {
            matches!(
                r.action,
                Action::VoteL1Hash(_) | Action::VoteAbciDigest | Action::CSigner(2)
            )
        })
}

#[cfg(test)]
unsafe fn is_signer(_: &State, chain: u8, address: &Address) -> bool {
    chain == 1 && *address == [7; 20]
}

#[cfg(test)]
mod tests {
    use super::*;
    use Action::*;

    fn hash(height: u64) -> Action {
        VoteL1Hash(HashVote {
            pad: [0; 32],
            height,
        })
    }

    fn check(actions: Vec<Action>, chain: u8, mode: bool, bypass: bool, restricted: bool) -> bool {
        let addr = [7; 20];
        let set = |include: bool| {
            if include {
                BTreeSet::from([addr])
            } else {
                BTreeSet::new()
            }
        };
        let state = State {
            prefix: [0; 0x180],
            restricted: set(restricted),
            mid: [0; 0x2f0 - 0x198],
            bypass: set(bypass),
        };
        let rows = actions
            .into_iter()
            .map(|action| Row {
                head: [0; 16],
                action,
            })
            .collect();
        batch_gate(
            &state,
            chain,
            &Batch {
                rows,
                pad: 0,
                signer: addr,
            },
            42,
            &mode,
        )
    }

    #[test]
    fn layout_and_first_set_precedence() {
        use std::mem::{offset_of, size_of};
        assert_eq!(offset_of!(State, restricted), 0x180);
        assert_eq!(offset_of!(State, bypass), 0x2f0);
        assert_eq!(offset_of!(Batch, signer), 0x20);
        assert_eq!(offset_of!(Row, action), 16);
        assert_eq!(size_of::<Row>(), 360);
        assert!(check(vec![], 0, true, true, true));
        assert!(!check(vec![], 1, false, false, false));
        assert!(!check(vec![hash(42)], 0, false, false, false));
    }
    #[test]
    fn hash_exception_precedes_second_set() {
        assert!(check(vec![hash(42), hash(42)], 1, false, false, true));
        assert!(!check(vec![hash(42), hash(43)], 1, false, false, true));
        assert!(!check(vec![hash(42)], 1, true, false, true));
        assert!(!check(
            vec![hash(42), VoteAbciDigest],
            1,
            false,
            false,
            true
        ));
        assert!(!check(vec![CSigner(2)], 1, false, false, true));
    }
    #[test]
    fn every_row_must_qualify() {
        assert!(check(
            vec![hash(0), CSigner(2), VoteAbciDigest],
            1,
            true,
            false,
            false
        ));
        for other in [
            CSigner(1),
            CSigner(3),
            V59,
            V61,
            V85,
            VoteGlobal(Vote::First, [0; 336]),
            VoteGlobal(Vote::Last, [0; 336]),
        ] {
            assert!(!check(vec![VoteAbciDigest, other], 1, false, false, false));
        }
    }
}
