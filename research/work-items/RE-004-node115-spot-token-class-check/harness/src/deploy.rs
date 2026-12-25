//! Which tokens a spot deploy action names, and whether all of them are ordinary tokens.
use crate::err::L1Error;
use crate::spot_meta::{wire_spot, SpotMeta};
use classes::Classes;

#[repr(C)]
pub struct SpotState {
    _p0: [u64; 0x12],
    pub spot_meta: SpotMeta,
    _p1: [u64; 3],
    pub classes: Classes,
}
const _: [(); 0xd8] = [(); std::mem::offset_of!(SpotState, classes)];
impl SpotState {
    pub fn spot_meta(&self) -> &SpotMeta { &self.spot_meta }
}

#[repr(C)] pub struct At8 { pub token: usize }
#[repr(C)] pub struct Two8 { pub tokens: [usize; 2] }
#[repr(C)] pub struct At20 { _p: [u64; 3], pub token: usize }
#[repr(C)] pub struct At48 { _p: [u64; 8], pub spot: usize }
#[repr(C)] pub struct At50 { _p: [u64; 9], pub token: usize }
#[repr(C)] pub struct At60 { _name: String, _p: [u64; 9], pub token: usize }

/// Sixteen spot deploy actions; only the fields that the check reads are modelled.
pub enum SpotDeployAction {
    A0,
    A1,
    A2(At50),
    A3(At20),
    A4(Two8),
    A5(At48),
    A6(At8),
    A7(At20),
    A8(At60),
    A9(At20),
    A10,
    A11(At8),
    A12(At8),
    A13(At8),
    A14(At8),
    A15(At8),
}
use SpotDeployAction as D;

#[inline(never)]
pub fn check(state: &SpotState, action: &D) -> Result<(), L1Error> {
    let tokens = match action {
        D::A0 | D::A1 | D::A10 => return Ok(()),
        D::A4(Two8 { tokens }) => tokens.iter().map(|&token| state.spot_meta().check_token(token)).collect::<Result<Vec<_>, _>>()?,
        D::A5(At48 { spot, .. }) => {
            let spot = state.spot_meta().check_spot(wire_spot(*spot)?)?;
            state.spot_meta().spot(spot).tokens.iter().copied().collect()
        }
        D::A2(At50 { token, .. }) | D::A3(At20 { token, .. }) | D::A6(At8 { token }) | D::A7(At20 { token, .. }) | D::A8(At60 { token, .. })
        | D::A9(At20 { token, .. }) | D::A11(At8 { token }) | D::A12(At8 { token }) | D::A13(At8 { token }) | D::A14(At8 { token })
        | D::A15(At8 { token }) => vec![state.spot_meta().check_token(*token)?],
    };
    for token in tokens {
        if state.classes.class_of(token) { return Err(L1Error::NotAllowed("action not allowed for outcome deploy")); }
    }
    Ok(())
}

/// Other users of the collectors, as the node has them.
#[inline(never)]
pub fn other_pairs(state: &SpotState, a: &[usize], out: &mut Vec<Vec<usize>>) -> Result<(), L1Error> {
    out.push(a.iter().copied().collect());
    out.push(a.iter().map(|&token| state.spot_meta().check_token(token)).collect::<Result<Vec<_>, _>>()?);
    Ok(())
}
