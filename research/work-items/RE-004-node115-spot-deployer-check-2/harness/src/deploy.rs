//! Owner check of a spot deploy action.
use crate::err::L1Error;
use crate::spot_meta::{wire_spot, SpotMeta};
use staking::{Staking, User};

#[repr(C)]
pub struct ShortState {
    _p0: [u8; 0x90],
    pub spot_meta: SpotMeta,
    _p1: [u8; 0x3f00 - 0xc0],
    pub counter: std::cell::Cell<u64>,
    pub staking: Staking,
}
#[repr(C)]
pub struct LongState {
    _p0: [u8; 0x90],
    pub spot_meta: SpotMeta,
    _p1: [u8; 0x4a70 - 0xc0],
    pub counter: std::cell::Cell<u64>,
    pub staking: Staking,
}
pub trait State {
    fn spot_meta(&self) -> &SpotMeta;
    fn staking(&self) -> &Staking;
}
impl State for ShortState {
    fn spot_meta(&self) -> &SpotMeta { &self.spot_meta }
    fn staking(&self) -> &Staking { &self.staking }
}
impl State for LongState {
    fn spot_meta(&self) -> &SpotMeta { &self.spot_meta }
    fn staking(&self) -> &Staking { &self.staking }
}

#[repr(C)] pub struct At8 { pub token: usize }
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
    A4,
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

pub mod w00 { use super::*;
#[inline(never)]
pub fn check<S: State>(state: &S, user: &User, action: &D) -> Result<(), L1Error> {
    let spot_meta = state.spot_meta();
    let tokens = match action {
        D::A0 | D::A1 | D::A4 => return Ok(()),
        D::A10 => {
            if (0..spot_meta.tokens.len()).any(|token| spot_meta.token(token).deployer == Some(*user)) {
                return Ok(());
            }
            return Err(L1Error::NoDeployedToken("deployer has not deployed a spot token"));
        }
        D::A5(At48 { spot, .. }) => {
            let spot = spot_meta.check_spot(wire_spot(*spot)?)?;
            vec![spot_meta.spot(spot).tokens[0]]
        }
        &(D::A2(At50 { token, .. }) | D::A3(At20 { token, .. }) | D::A6(At8 { token }) | D::A7(At20 { token, .. }) | D::A8(At60 { token, .. })
        | D::A9(At20 { token, .. }) | D::A11(At8 { token }) | D::A12(At8 { token }) | D::A13(At8 { token }) | D::A14(At8 { token })
        | D::A15(At8 { token })) => vec![spot_meta.check_token(token)?],
    };
    for token in tokens {
        let user = if state.staking().is_active_validator(user) || *user == User::default() { None } else { Some(*user) };
        if spot_meta.token(token).deployer != user {
            return Err(L1Error::NotTokenDeployer);
        }
    }
    Ok(())
}

    /// A second, zero-sized user of the box allocation in this unit. A build device, not recovered code.
    #[cfg(k0)]
    #[inline(never)]
    pub fn unit_box() { std::hint::black_box(Box::new(())); }
    /// Another user of the allocation helper with other layouts: without it the size argument would be propagated into the helper.
    /// The allocations sit in rarely taken arms, as in the check above, so that the calls stay out of line.
    #[inline(never)]
    pub fn other_vectors<S: State>(state: &S, outer: u8, inner: u8, a: u32, b: [u64; 4], out: &mut (Vec<u32>, Vec<[u64; 4]>, u64)) {
        match outer {
            0 => out.2 = state.spot_meta().tokens.len() as u64,
            1 => out.2 += 5,
            2 => out.2 ^= 9,
            3 => out.2 = out.2.rotate_left(3),
            4 => out.2 = u64::from(a),
            5 => out.2 = b[0],
            6 => out.2 = b[1] ^ b[2],
            7 => match inner {
                0 => out.0 = vec![a],
                1 => out.1 = vec![b],
                2 => out.2 = 7,
                3 => out.2 += 11,
                4 => out.2 ^= 13,
                5 => out.2 = b[3],
                6 => out.2 = b[2],
                _ => out.2 = !out.2,
            },
            _ => out.2 = b[0] ^ b[3],
        }
    }
}
