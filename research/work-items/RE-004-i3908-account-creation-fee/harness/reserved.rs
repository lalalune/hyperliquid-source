//! Reserved addresses.
use base::Address;

/// Boundary for 0x4200d90. The node knows more forms; the stand-in knows 0x20, zeros and the kind.
#[inline(never)]
pub fn is_reserved(kind: u8, a: &Address) -> bool {
    a.0[0] == 0x20 && a.0[1..19] == [0; 18] && a.0[19] == kind
}

pub fn is_reserved_1_to_3(a: &Address) -> bool {
    is_reserved(1, a) || is_reserved(2, a) || is_reserved(3, a)
}
