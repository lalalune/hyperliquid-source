//! Offline effect projection of #115 send cancellation at 0x2ca5820.
//! No captured object is accessed; reference arithmetic is sequential. Helpers
//! supply effects and synthetic unwind tokens. Deallocation must not unwind.
use crate::cancel::Failure;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect {
    Driver(u8),
    Timer,
    Free { pointer: u64, capacity: u64 },
}

/// Fields selected by the observed nested suspension predicates. Inactive
/// union storage is ignored. Buffer capacities retain their raw 64-bit values.
pub struct State {
    pub outer: u8,
    pub middle: u8,
    pub inner: u8,
    pub timer: u8,
    pub driver: u8,
    pub references: u64,
    pub timer_owned: u8,
    pub first_capacity: u64,
    pub first_pointer: u64,
    pub second_capacity: u64,
    pub second_pointer: u64,
}

impl State {
    pub fn cancel(
        &mut self,
        mut effect: impl FnMut(Effect) -> Result<(), u64>,
    ) -> Result<(), Failure> {
        if self.outer != 3 || self.middle != 3 {
            return Ok(());
        }
        let mut unwind = None;
        if self.inner == 3 && self.timer == 3 {
            self.references = self.references.wrapping_sub(1);
            if self.references == 0 {
                unwind = effect(Effect::Driver(u8::from(self.driver != 0))).err();
            }
            if let Err(token) = effect(Effect::Timer) {
                if unwind.is_some() {
                    return Err(Failure::Abort);
                }
                unwind = Some(token);
            }
            self.timer_owned = 0;
        }
        if self.first_capacity != 0 {
            assert!(
                effect(Effect::Free {
                    pointer: self.first_pointer,
                    capacity: self.first_capacity,
                })
                .is_ok(),
                "deallocation must not unwind"
            );
        }
        // Normal code uses NEG/JO/JAE; the landing path uses TEST/JG.
        // For valid capacities they agree, but preserve the raw predicates.
        let release_second = if unwind.is_some() {
            (self.second_capacity as i64) > 0
        } else {
            self.second_capacity != 0 && self.second_capacity != (1 << 63)
        };
        if release_second {
            assert!(
                effect(Effect::Free {
                    pointer: self.second_pointer,
                    capacity: self.second_capacity,
                })
                .is_ok(),
                "deallocation must not unwind"
            );
        }
        match unwind {
            Some(token) => Err(Failure::Unwind(token)),
            None => Ok(()),
        }
    }
}
