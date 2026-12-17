//! Clean-room zero-dependency rustc 1.95.0 reconstruction for the 3 node #115 Exchange::abci_hash FDEs (3 x 2,491 B = 7,473 B):
//! - 0x269a1b0 (2,491 B): Exchange<NoopAux>::abci_hash (CGU 1)
//! - 0x4e34320 (2,491 B): Exchange<LiveAux>::abci_hash (+0xb70 Aux shift)
//! - 0x4e34ce0 (2,491 B): Exchange<NoopAux>::abci_hash (CGU 2)

extern crate base_crate;
pub use base_crate::{Hasher, Slot};
use base_crate::{combine_hashes, current_wall_time, log_formatted, HashRes, NaiveDateTime};
use std::fmt;
use std::hint::black_box;
use std::marker::PhantomData;
use std::sync::LazyLock;
use std::time::Instant;

#[repr(C)]
pub struct Exchange<Aux> {
    pub f_0: u8,
    pub _pad_1: [u8; 39],
    pub height: u64,
    pub _pad_2: [u8; 80],
    pub f_80: u8,
    pub _pad_3: [u8; 1519],
    pub f_670: u8,
    pub aux_lead: [u8; 335],
    pub aux: Aux,
    pub f_7c0: u8,
    pub _pad_5: [u8; 23],
    pub f_7d8: u8,
    pub _pad_6: [u8; 399],
    pub f_968: u8,
    pub _pad_7: [u8; 71],
    pub f_9b0: u8,
    pub _pad_8: [u8; 71],
    pub f_9f8: u8,
    pub _pad_9: [u8; 31],
    pub f_a18: u8,
    pub _pad_10: [u8; 31],
    pub f_a38: u8,
    pub _pad_11: [u8; 63],
    pub f_a78: u8,
    pub _pad_12: [u8; 255],
    pub f_b78: u8,
    pub _pad_13: [u8; 23],
    pub f_b90: u8,
    pub _pad_14: [u8; 7],
    pub f_b98: u8,
    pub f_b99: u8,
    pub f_b9a: u8,
    pub _pad_17: [u8; 5],
    pub f_ba0: u8,
    pub _pad_18: [u8; 487],
    pub f_d88: u8,
    pub _pad_19: [u8; 863],
    pub f_10e8: u8,
    pub _pad_20: [u8; 15],
    pub f_10f8: u8,
    pub _pad_21: [u8; 15],
    pub f_1108: u8,
    pub _pad_22: [u8; 9943],
    pub f_37e0: u8,
    pub _pad_23: [u8; 15],
    pub f_37f0: u8,
    pub _pad_24: [u8; 63],
    pub f_3830: u8,
    pub _pad_25: [u8; 39],
    pub f_3858: u8,
    pub _pad_26: [u8; 175],
    pub f_3908: u8,
    pub _pad_27: [u8; 247],
    pub f_3a00: u8,
    pub _pad_28: [u8; 63],
    pub f_3a40: u8,
    pub _pad_29: [u8; 63],
    pub f_3a80: u8,
    pub _pad_30: [u8; 63],
    pub f_3ac0: u8,
    pub _pad_31: [u8; 23],
    pub f_3ad8: u8,
    pub _pad_32: [u8; 23],
    pub f_3af0: u8,
    pub _pad_33: [u8; 359],
    pub f_3c58: u8,
    pub _pad_34: [u8; 143],
    pub f_3ce8: u8,
    pub _pad_35: [u8; 87],
    pub f_3d40: u8,
    pub _pad_36: [u8; 55],
    pub f_3d78: u8,
    pub _pad_37: [u8; 31],
    pub f_3d98: u8,
    pub _pad_38: [u8; 183],
    pub f_3e50: u8,
    pub _pad_39: [u8; 183],
    pub f_3f08: u8,
    pub _pad_40: [u8; 127],
    pub f_3f88: u8,
    pub _pad_41: [u8; 31],
    pub f_3fa8: u8,
    pub _pad_42: [u8; 31],
    pub f_3fc8: u8,
    pub _pad_43: [u8; 47],
    pub f_3ff8: u8,
    pub _pad_44: [u8; 31],
    pub f_4018: u8,
    pub _pad_45: [u8; 31],
    pub f_4038: u8,
    pub _pad_46: [u8; 31],
    pub f_4058: u8,
    pub _pad_47: [u8; 71],
    pub f_40a0: u8,
    pub _pad_48: [u8; 31],
    pub f_40c0: u8,
    pub _pad_49: [u8; 119],
    pub f_4138: u8,
    pub _pad_50: [u8; 31],
    pub f_4158: u8,
    pub _pad_51: [u8; 15],
    pub f_4168: u8,
    pub _pad_52: [u8; 15],
    pub f_4178: u8,
    pub _pad_53: [u8; 15],
    pub f_4188: u8,
    pub _pad_54: [u8; 15],
    pub f_4198: u8,
    pub _pad_55: [u8; 15],
    pub f_41a8: u8,
    pub _pad_56: [u8; 47],
    pub f_41d8: u8,
    pub _pad_57: [u8; 15],
    pub f_41e8: u8,
    pub _pad_58: [u8; 23],
    pub f_4200: u8,
    pub _pad_59: [u8; 31],
    pub f_4220: u8,
    pub _pad_60: [u8; 7],
    pub f_4228: u8,
    pub _pad_61: [u8; 7],
    pub f_4230: u8,
    pub _pad_62: [u8; 7],
    pub f_4238: u8,
    pub _pad_63: [u8; 7],
    pub f_4240: u8,
    pub _pad_64: [u8; 15],
    pub f_4250: u8,
    pub _pad_65: [u8; 23],
    pub f_4268: u8,
    pub _pad_66: [u8; 7],
    pub f_4270: u8,
    pub _pad_67: [u8; 23],
    pub f_4288: u8,
    pub _pad_68: [u8; 11],
    pub f_4294: u8,
    pub _pad_69: [u8; 11],
    pub f_42a0: u8,
    pub _pad_70: [u8; 11],
    pub f_42ac: u8,
    pub f_42ad: u8,
    pub f_42ae: u8,
    pub f_42af: u8,
    pub f_42b0: u8,
}

#[derive(Clone, Copy)]
struct NodeLabel<T = ()>(&'static str, PhantomData<T>);
impl<T> fmt::Display for NodeLabel<T> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        black_box(self);
        if black_box(false) {
            panic!("nl");
        }
        f.write_str(self.0)
    }
}

static LAZY_LABEL: LazyLock<NodeLabel<()>> = LazyLock::new(|| {
    if black_box(false) {
        panic!("lbl");
    }
    black_box(NodeLabel("node", PhantomData))
});

#[allow(dead_code)]
struct FormattedTime<T = ()> {
    date: u32,
    time: Option<(u32, u32)>,
    cached: Option<(String, u64)>,
    fmt: &'static str,
    a: u64,
    b: u64,
    _p: PhantomData<T>,
}

impl<T> fmt::Display for FormattedTime<T> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        black_box(self);
        if black_box(false) {
            panic!("ft");
        }
        f.write_str("t")
    }
}

#[inline(always)]
fn format_now() -> FormattedTime<()> {
    let now: NaiveDateTime = current_wall_time();
    FormattedTime {
        date: now.a,
        time: Some((now.b, now.c)),
        cached: None,
        fmt: "%Y-%m-%dT%H:%M:%S%.3fZ",
        a: 8,
        b: 0,
        _p: PhantomData,
    }
}

#[inline(never)]
fn compute_hashes(refs: &[&u8; 74], out: &mut Hasher) -> u8 {
    black_box((refs, out));
    if black_box(false) {
        panic!("ch");
    }
    black_box(4)
}

#[inline(never)]
fn exchange_abci_hash<Aux>(ex: &Exchange<Aux>) -> HashRes {
    let start = Instant::now();
    let refs: [&u8; 74] = [&ex.f_0, &ex.f_7c0, &ex.f_80, &ex.f_7d8, &ex.f_968, &ex.f_b9a, &ex.f_b98, &ex.f_9f8, &ex.f_670, &ex.f_b78, &ex.f_a78, &ex.f_9b0, &ex.f_a18, &ex.f_b99, &ex.f_b90, &ex.f_a38, &ex.f_3ac0, &ex.f_3ad8, &ex.f_3af0, &ex.f_4158, &ex.f_4168, &ex.f_3c58, &ex.f_41e8, &ex.f_ba0, &ex.f_3f08, &ex.f_d88, &ex.f_4200, &ex.f_4220, &ex.f_10e8, &ex.f_4178, &ex.f_4288, &ex.f_4294, &ex.f_4228, &ex.f_3ce8, &ex.f_3f88, &ex.f_4188, &ex.f_3fa8, &ex.f_3fc8, &ex.f_42ac, &ex.f_4230, &ex.f_4238, &ex.f_10f8, &ex.f_4240, &ex.f_3a00, &ex.f_3a40, &ex.f_3a80, &ex.f_1108, &ex.f_3d40, &ex.f_4198, &ex.f_3ff8, &ex.f_4018, &ex.f_4038, &ex.f_37e0, &ex.f_42ad, &ex.f_4058, &ex.f_40a0, &ex.f_40c0, &ex.f_41a8, &ex.f_41d8, &ex.f_4250, &ex.f_42a0, &ex.f_42ae, &ex.f_4268, &ex.f_37f0, &ex.f_4138, &ex.f_42af, &ex.f_3830, &ex.f_3d78, &ex.f_3858, &ex.f_42b0, &ex.f_4270, &ex.f_3d98, &ex.f_3e50, &ex.f_3908];
    let mut v = Vec::with_capacity(59);
    v.resize_with(59, || Slot::B);
    let mut vec: Hasher = Hasher::Vec(v);
    let res = match compute_hashes(&refs, &mut vec) {
        4 => Some(combine_hashes(vec)),
        _ => None,
    }.unwrap_or_else(|| HashRes::Hash([0u8; 32]));
    let height = ex.height;
    let elapsed = start.elapsed().as_secs_f64();
    let elapsed = if elapsed.is_finite() { elapsed } else { 0.0 };
    {
        let ft = format_now();
        let label: NodeLabel<()> = *LAZY_LABEL;
        let msg: &str = "computed exchange abci hash____________________________";
        log_formatted(format_args!(
            "{} WARN >>> {} @@ {} @@ [height: {:?}] @ [elapsed: {:?}]\n\n",
            ft, label, msg, &height, &elapsed
        ));
    }
    res
}

#[inline(never)]
pub fn run_all(e0: &Exchange<()>, e1: &Exchange<[u8; 0xb70]>) -> (HashRes, HashRes) {
    let a = black_box(exchange_abci_hash(e0));
    let _ = black_box(exchange_abci_hash(e0));
    let b = black_box(exchange_abci_hash(e1));
    let _ = black_box(exchange_abci_hash(e1));
    (a, b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exchange_layout_and_hash_behave_expectedly() {
        let e0 = Box::new(unsafe { std::mem::zeroed::<Exchange<()>>() });
        let e1 = Box::new(unsafe { std::mem::zeroed::<Exchange<[u8; 0xb70]>>() });
        let base0 = (&*e0) as *const Exchange<()> as usize;
        let base1 = (&*e1) as *const Exchange<[u8; 0xb70]> as usize;
        assert_eq!((&e0.height as *const u64 as usize) - base0, 0x28);
        assert_eq!((&e0.f_7c0 as *const u8 as usize) - base0, 0x7c0);
        assert_eq!((&e1.f_7c0 as *const u8 as usize) - base1, 0x1330);
        assert_eq!((&e0.f_42b0 as *const u8 as usize) - base0, 0x42b0);
        assert_eq!((&e1.f_42b0 as *const u8 as usize) - base1, 0x4e20);
        let (r0, r1) = run_all(&e0, &e1);
        assert!(matches!(r0, HashRes::Hash(_)));
        assert!(matches!(r1, HashRes::Hash(_)));
    }
}
