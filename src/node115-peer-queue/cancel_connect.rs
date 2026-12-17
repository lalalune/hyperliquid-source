//! Static effect recovery of node #115 connect cancellation at 0x2caaf60.
//! No real descriptor or captured object is accessed. Helpers remain opaque;
//! synthetic Err tokens model unwinding. Close must not unwind.
use crate::cancel::Failure;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect {
    SavedError { offset: u16 },
    Deregister,
    Close(u32),
    Release,
}

pub struct State {
    pub suspended: u8,
    pub stage: u8,
    pub socket_stage: u8,
    pub socket_kind: u8,
    pub saved_error: u64,
    pub raw_descriptor: u32,
    pub registered_descriptor: u32,
    pub socket_owned: u8,
    pub connect_owned: u8,
}

impl State {
    /// Only Deregister may update registered_descriptor, including on unwind.
    /// The close guard observes that updated value. Other helpers must leave
    /// the supplied descriptor unchanged. Callbacks own all external effects.
    pub fn cancel(
        &mut self,
        mut effect: impl FnMut(Effect, &mut u32) -> Result<(), u64>,
    ) -> Result<(), Failure> {
        use Effect::*;
        if self.suspended != 3 {
            return Ok(());
        }
        if self.stage == 3 {
            let result = if self.saved_error as u16 == 3 {
                effect(SavedError { offset: 0x70 }, &mut self.registered_descriptor)
            } else {
                Ok(())
            };
            self.connect_owned = 0;
            return result.map_err(Failure::Unwind);
        }
        if self.stage != 4 {
            return Ok(());
        }
        let mut unwind = None;
        if self.socket_stage == 3 {
            match self.socket_kind {
                0 => assert!(
                    effect(Close(self.raw_descriptor), &mut self.registered_descriptor).is_ok(),
                    "close must not unwind"
                ),
                3 => {
                    unwind = effect(Deregister, &mut self.registered_descriptor).err();
                    if self.registered_descriptor != u32::MAX {
                        assert!(
                            effect(
                                Close(self.registered_descriptor),
                                &mut self.registered_descriptor
                            )
                            .is_ok(),
                            "close must not unwind"
                        );
                    }
                    if let Err(token) = effect(Release, &mut self.registered_descriptor) {
                        if unwind.is_some() {
                            return Err(Failure::Abort);
                        }
                        unwind = Some(token);
                    }
                }
                _ => {}
            }
        }
        if self.saved_error != 0 {
            if let Err(token) = effect(SavedError { offset: 0x68 }, &mut self.registered_descriptor)
            {
                if unwind.is_some() {
                    return Err(Failure::Abort);
                }
                unwind = Some(token);
            }
        }
        self.socket_owned = 0;
        self.connect_owned = 0;
        match unwind {
            Some(token) => Err(Failure::Unwind(token)),
            None => Ok(()),
        }
    }
}
