//! Offline cleanup projection of #115 0x2ca4090. Helpers are supplied effects;
//! this module never accesses a socket, allocator, or captured object layout.
//! Err models a helper unwinding, not a recoverable native Result. Free is
//! assumed non-unwinding. The caller owns and disposes all actual resources.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect {
    Connect,
    Send,
    Header,
    Body,
    Free { pointer: u64, capacity: u64 },
    Stream,
    Driver(u8),
    Timer,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Unwind(u64),
    Abort,
}

/// Raw discriminants and scalar fields projected from the selected dispatcher.
/// Fields not selected by `tag` are ignored, including inactive union storage.
pub struct State {
    pub tag: u8,
    pub suspended: u8,
    pub nested: u8,
    pub driver: u8,
    pub references: u64,
    pub pointer: u64,
    pub capacity: u64,
    pub stream_owned: u8,
    pub body_owned: u8,
}

fn finish(first: Result<(), Failure>, next: Result<(), u64>) -> Result<(), Failure> {
    match (first, next) {
        (Err(_), Err(_)) => Err(Failure::Abort),
        (Err(e), Ok(())) => Err(e),
        (Ok(()), Err(e)) => Err(Failure::Unwind(e)),
        (Ok(()), Ok(())) => Ok(()),
    }
}

impl State {
    /// Complete normal or single-unwind cleanup. A second unwind terminates
    /// the projection with Abort, without invoking later effects.
    pub fn cancel(
        &mut self,
        mut effect: impl FnMut(Effect) -> Result<(), u64>,
    ) -> Result<(), Failure> {
        use Effect::*;
        let mut result = Ok(());
        match self.tag {
            3 => return effect(Connect).map_err(Failure::Unwind),
            4 | 5 => {
                if self.suspended == 3 {
                    let inner = if self.tag == 4 {
                        Some(Send)
                    } else {
                        match self.nested {
                            3 => Some(Header),
                            5 => Some(Body),
                            _ => None,
                        }
                    };
                    if let Some(inner) = inner {
                        result = effect(inner).map_err(Failure::Unwind);
                        if self.tag == 4 || self.nested == 5 {
                            if self.capacity != 0 {
                                // The native allocator call has no unwind edge.
                                assert!(
                                    effect(Free {
                                        pointer: self.pointer,
                                        capacity: self.capacity
                                    })
                                    .is_ok(),
                                    "deallocation must not unwind"
                                );
                            }
                            if self.tag == 5 {
                                self.body_owned = 0;
                            }
                        }
                    }
                }
                result = finish(result, effect(Stream));
                if result != Err(Failure::Abort) {
                    self.stream_owned = 0;
                }
                result
            }
            6 if self.suspended == 3 && self.nested == 3 => {
                self.references = self.references.wrapping_sub(1);
                if self.references == 0 {
                    result = effect(Driver(u8::from(self.driver != 0))).map_err(Failure::Unwind);
                }
                finish(result, effect(Timer))
            }
            _ => Ok(()),
        }
    }
}
