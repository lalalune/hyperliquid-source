// SPDX-License-Identifier: MIT
// Adapted from RE-008-staking-token-delegate/delegate.rs. Static probe.
pub mod staking {
    use super::Error;
    use std::collections::BTreeMap;
    type Address = [u8; 20];
    type Exemptions = BTreeMap<Address, ()>;

    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    #[repr(C)]
    pub struct Time {
        day: i32,
        seconds: u32,
        nanos: u32,
    }

    use super::require_native;
    #[repr(C)]
    pub struct Exchange {
        prefix: [u8; 0x60],
        now: Time,
        pad: [u8; 0x14],
        native: u32,
        pad2: [u8; 0xb16],
        chain: u8,
        pad3: [u8; 0x1ed],
        staking: [u8; 0x308],
        minimum: u64,
    }

    #[allow(dead_code)]
    pub struct Request {
        now: Time,
        chain: u8,
        user: Address,
        validator: Address,
        amount: u64,
        mode: Mode,
    }

    #[repr(u64)]
    pub enum Mode {
        Undelegate(u64),
        Unchecked(u64),
        Delegate(bool),
    }

    unsafe extern "Rust" {
        fn ledger(state: &mut [u8; 0x308], request: Request) -> Result<(), Error>;
        fn registration(state: &[u8; 0x308], validator: Address) -> Result<Time, Error>;
        fn exempt(chain: u8) -> &'static Exemptions;
        fn deadline(registered: Time, seconds: f64) -> Time;
    }

    #[no_mangle]
    pub fn get_ptr() -> for<'a, 'b> fn(&'a Exemptions, &'b Address) -> Option<&'a ()> {
        Exemptions::get
    }

    #[unsafe(no_mangle)]
    pub fn token_delegate(
        e: &mut Exchange,
        user: &Address,
        validator: &Address,
        amount: u64,
        kind: u8,
    ) -> Result<(), Error> {
        require_native(e.native, Error::E266)?;
        if amount == 0 {
            return Err(Error::E51);
        }
        let mode = match kind {
            0 => Mode::Delegate(false),
            1 => {
                let minimum = if user == validator {
                    let registered = unsafe { registration(&e.staking, *validator) }?;
                    if unsafe { exempt(e.chain) }.get(validator).is_some() {
                        e.minimum
                    } else if {
                        let expiry = unsafe { deadline(registered, 31_557_600.0) };
                        let now = e.now;
                        expiry < now
                    } {
                        0
                    } else {
                        e.minimum
                    }
                } else {
                    0
                };
                Mode::Undelegate(minimum)
            }
            other => Mode::Unchecked(other as u64),
        };
        unsafe {
            ledger(
                &mut e.staking,
                Request {
                    chain: e.chain,
                    now: e.now,
                    user: *user,
                    validator: *validator,
                    amount,
                    mode,
                },
            )
        }?;
        Ok(())
    }
}

#[no_mangle]
pub fn require_native(tag: u32, missing: Error) -> Result<(), Error> {
    if tag == 1 {
        Ok(())
    } else {
        Err(missing)
    }
}
