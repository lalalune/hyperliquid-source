//! Two nested dispatch tables in #115 FDE 0x28cd7a0. These tags are the
//! in-memory words at +0 and +8. See RE-010-i3912-order-setting-votes-115 for
//! the kkk (Pool) and mmm (Items) bindings.
//! Value units remain unresolved.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Sweep {
    Items,
    Pool,
}

/// Only the fields touched directly by the dispatcher are projected here.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Controls {
    pub flag: bool,
    pub value: u64,
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct SweepState {
    /// Flag at +0xa71, value at +0xa60.
    pub items: Controls,
    /// Flag at +0x39fd, value at +0x39d0.
    pub pool: Controls,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Result tag 0x1a2.
    Applied,
    /// Result tag 0x154 with the rejected word at +8.
    Rejected(u64),
}

impl SweepState {
    /// The caller supplies the two sweep bodies through a callback. Only
    /// selector 2 invokes it, after clearing the selected flag. None means
    /// the pair is outside the recovered arms, without inferring an error.
    pub fn dispatch(
        &mut self,
        tag: u64,
        selector: u64,
        payload: u64,
        run: impl FnOnce(Sweep, &Self),
    ) -> Option<Outcome> {
        let (kind, controls) = match tag {
            126 => (Sweep::Items, &mut self.items),
            124 => (Sweep::Pool, &mut self.pool),
            _ => return None,
        };
        match selector {
            0 => controls.flag = true,
            1 => controls.flag = false,
            2 => {
                controls.flag = false;
                run(kind, self);
            }
            3 if payload >= 0x0ccc_cccc_cccc_cccc => return Some(Outcome::Rejected(payload)),
            3 => controls.value = payload,
            _ => return None,
        }
        Some(Outcome::Applied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INITIAL: SweepState = SweepState {
        items: Controls {
            flag: true,
            value: 11,
        },
        pool: Controls {
            flag: true,
            value: 22,
        },
    };

    fn unexpected(_: Sweep, _: &SweepState) {
        panic!("unexpected sweep");
    }

    #[test]
    fn only_selector_two_runs_and_observes_clear_even_on_repeat() {
        for (tag, kind) in [(126, Sweep::Items), (124, Sweep::Pool)] {
            let mut state = INITIAL;
            let mut cleared = INITIAL;
            match kind {
                Sweep::Items => cleared.items.flag = false,
                Sweep::Pool => cleared.pool.flag = false,
            }
            let mut calls = 0;
            for selector in [2, 2, 0, 1, 0] {
                let result = state.dispatch(tag, selector, u64::MAX, |actual, seen| {
                    assert_eq!((actual, *seen), (kind, cleared));
                    assert_eq!(selector, 2);
                    calls += 1;
                });
                assert_eq!(result, Some(Outcome::Applied));
                assert_eq!(state, if selector == 0 { INITIAL } else { cleared });
            }
            assert_eq!(calls, 2);
        }
    }

    #[test]
    fn unsigned_guard_preserves_both_controls_on_error() {
        let limit = u64::MAX / 20;
        for tag in [124, 126] {
            for word in [0, limit - 1, limit, limit + 1, u64::MAX] {
                let mut state = INITIAL;
                let result = state.dispatch(tag, 3, word, unexpected);
                let mut expected = INITIAL;
                if word < limit {
                    assert_eq!(result, Some(Outcome::Applied));
                    if tag == 124 {
                        expected.pool.value = word;
                    } else {
                        expected.items.value = word;
                    }
                } else {
                    assert_eq!(result, Some(Outcome::Rejected(word)));
                }
                assert_eq!(state, expected);
            }
        }
        for (tag, selector) in [(125, 2), (124, 4), (126, u64::MAX)] {
            let mut state = INITIAL;
            assert_eq!(state.dispatch(tag, selector, 0, unexpected), None);
            assert_eq!(state, INITIAL);
        }
    }
}
