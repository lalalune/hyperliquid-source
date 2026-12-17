//! RE-010. Predicate at 0x42009d0 (126 B), reached through GOT slot 0x64e6b00
//! from 0x28ce4cd, 0x538da56 and 0x5398876. True for the 21 low 0x08xx keys
//! (indices 6..=26 of the enumeration); the name is inferred.
use super::keys::{Known, User};

#[inline(never)]
pub fn is_fixed_system_address(user: &User) -> bool {
    matches!(
        super::lookup::known(user),
        Some(
            Known::Low0800
        | Known::Low0813
        | Known::Low0801
        | Known::Low0802
        | Known::Low0803
        | Known::Low0804
        | Known::Low0805
        | Known::Low0806
        | Known::Low0807
        | Known::Low0808
        | Known::Low0809
        | Known::Low080A
        | Known::Low080B
        | Known::Low080C
        | Known::Low080D
        | Known::Low080E
        | Known::Low080F
        | Known::Low0810
        | Known::Low0811
        | Known::Low0812
        | Known::Low0814
        )
    )
}
