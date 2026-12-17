//! Owned signed block admission at 0x2786870. The backend supplies the three
//! independently dispatched operations. Provider and rule failures retain
//! their original payloads.
use super::{BLOCK_CERT_ABSENT_TAG, DIGEST_VARIANT_BLOCK};

/// Read-only view of the certificate words used by the native selector.
/// Word zero starts at block +0x18. No other fields are decoded here.
pub trait SignedBlock {
    fn certificate_words(&self) -> &[u64; 27];
    fn proposer(&self) -> &[u8; 20];
    fn signature(&self) -> &[u8; 65];
}

pub trait Backend<B> {
    type Stakes;
    type Error;
    fn lookup(&self, round: u64) -> Result<&Self::Stakes, Self::Error>;
    fn check(
        message: &(u64, &B),
        proposer: &[u8; 20],
        signature: &[u8; 65],
        stakes: &Self::Stakes,
    ) -> bool;
    fn invalid_signer() -> Self::Error;
    fn rules(&self, block: &B) -> Result<(), Self::Error>;
}

#[inline(always)]
fn validate<B: SignedBlock, S: Backend<B>>(block: &B, state: &S) -> Result<(), S::Error> {
    let words = block.certificate_words();
    let composite = if words[18] == BLOCK_CERT_ABSENT_TAG {
        &words[..]
    } else {
        &words[18..]
    };
    let slot = if words[0] != BLOCK_CERT_ABSENT_TAG {
        composite
    } else {
        &words[1..]
    };
    let set = state.lookup(slot[8])?;
    if !S::check(
        &(DIGEST_VARIANT_BLOCK, block),
        block.proposer(),
        block.signature(),
        set,
    ) {
        return Err(S::invalid_signer());
    }
    state.rules(block)
}

/// Move the same block into the result only when all three checks succeed.
#[inline(always)]
pub fn admit<B: SignedBlock, S: Backend<B>>(block: B, state: &S) -> Result<B, S::Error> {
    validate(&block, state)?;
    Ok(block)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::RefCell, rc::Rc};

    type Events = Rc<RefCell<Vec<&'static str>>>;
    struct Block([u64; 27], Events);
    impl Drop for Block {
        fn drop(&mut self) {
            self.1.borrow_mut().push("drop")
        }
    }
    impl SignedBlock for Block {
        fn certificate_words(&self) -> &[u64; 27] {
            &self.0
        }
        fn proposer(&self) -> &[u8; 20] {
            &[4; 20]
        }
        fn signature(&self) -> &[u8; 65] {
            &[7; 65]
        }
    }

    struct State {
        round: u64,
        fail: u8,
        events: Events,
    }
    impl Backend<Block> for State {
        type Stakes = State;
        type Error = (u8, u64);
        fn lookup(&self, round: u64) -> Result<&Self, Self::Error> {
            self.events.borrow_mut().push("lookup");
            assert_eq!(round, self.round);
            if self.fail == 1 {
                Err((0x28, round))
            } else {
                Ok(self)
            }
        }
        fn check(
            message: &(u64, &Block),
            proposer: &[u8; 20],
            signature: &[u8; 65],
            stakes: &Self,
        ) -> bool {
            assert_eq!(message.0, 0);
            assert!(Rc::ptr_eq(&message.1.1, &stakes.events));
            assert_eq!(proposer, &[4; 20]);
            assert_eq!(signature, &[7; 65]);
            stakes.events.borrow_mut().push("check");
            stakes.fail != 2
        }
        fn invalid_signer() -> Self::Error {
            (1, 0)
        }
        fn rules(&self, block: &Block) -> Result<(), Self::Error> {
            assert!(Rc::ptr_eq(&block.1, &self.events));
            self.events.borrow_mut().push("rules");
            if self.fail == 3 {
                Err((0x10, u64::MAX))
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn certificate_slots_and_first_error_preserve_block_ownership() {
        let absent = 0x8000_0000_0000_0001;
        for (primary, secondary, round) in [
            (absent, absent, 0),
            (absent, 1, 0),
            (absent - 1, absent, 9),
            (absent + 1, absent - 1, u64::MAX),
        ] {
            for fail in 0..=3 {
                let mut words = [7; 27];
                words[0] = primary;
                words[18] = secondary;
                words[8] = 9;
                words[9] = 0;
                words[26] = u64::MAX;
                let events = Events::default();
                let state = State {
                    round,
                    fail,
                    events: events.clone(),
                };
                let result = admit(Block(words, events.clone()), &state);
                if fail == 0 {
                    let block = result.unwrap();
                    assert_eq!(block.0, words);
                    assert_eq!(*events.borrow(), ["lookup", "check", "rules"]);
                    drop(block);
                } else {
                    let expected = [(0x28, round), (1, 0), (0x10, u64::MAX)];
                    assert_eq!(result.err(), Some(expected[usize::from(fail - 1)]));
                }
                let n = if fail == 0 { 3 } else { usize::from(fail) };
                let mut log = ["lookup", "check", "rules"][..n].to_vec();
                log.push("drop");
                assert_eq!(*events.borrow(), log);
            }
        }
    }
}
