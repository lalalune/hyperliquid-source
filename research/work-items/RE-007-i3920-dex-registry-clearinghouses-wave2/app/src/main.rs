#![forbid(unsafe_code)]

use dexreg_w2_ext::{
    apply_item, compute_summary, fee_action, Ch, ErrKind, OptArg, St, St2, UserState,
};
use std::sync::LazyLock;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static ALLOC: Jemalloc = Jemalloc;

static DEFAULT_USER: LazyLock<UserState> =
    LazyLock::new(|| std::hint::black_box(UserState { pad: [0; 0x78] }));

#[inline(never)]
pub fn map_get_user<'a>(m: &'a [u8; 0xe8], mut user: [u8; 20]) -> Option<&'a UserState> {
    user[0] = user[0].wrapping_add(1);
    std::hint::black_box((m, user));
    std::hint::black_box(None)
}

#[inline(always)]
fn account_value(ch: &Ch, user: [u8; 20]) -> i64 {
    let u = map_get_user(&ch.map_60, user).unwrap_or(&*DEFAULT_USER);
    compute_summary(u, 1, OptArg::Unit, &ch.field_148, ch).val
}

#[inline(never)]
pub fn dexreg_apply_items_st1(st: &mut St, items: Vec<(usize, u32)>) {
    for (asset, val) in items {
        let pdi = asset / 10_000;
        let ch = st.chs.get_mut(pdi);
        if let Err(err) = apply_item(ch, asset, val) {
            drop(err);
        }
    }
}

#[inline(never)]
pub fn dexreg_apply_items_st2(st: &mut St2, items: Vec<(usize, u32)>) {
    for (asset, val) in items {
        let pdi = asset / 10_000;
        let ch = st.chs.get_mut(pdi);
        if let Err(err) = apply_item(ch, asset, val) {
            drop(err);
        }
    }
}

#[inline(never)]
pub fn dexreg_fee_gate_st1(
    st: &mut St,
    a2: usize,
    user: &[u8; 20],
    opt: Option<&u8>,
) -> Result<(), ErrKind> {
    if opt.is_some() {
        let ch = st.chs.get(0);
        if account_value(ch, *user) <= 99_999_999 {
            return Err(ErrKind::E138);
        }
    }
    fee_action(&mut st.fee_tracker, a2, user, opt)?;
    Ok(())
}

#[inline(never)]
pub fn dexreg_fee_gate_st2(
    st: &mut St2,
    a2: usize,
    user: &[u8; 20],
    opt: Option<&u8>,
) -> Result<(), ErrKind> {
    if opt.is_some() {
        let ch = st.chs.get(0);
        if account_value(ch, *user) <= 99_999_999 {
            return Err(ErrKind::E138);
        }
    }
    fee_action(&mut st.fee_tracker, a2, user, opt)?;
    Ok(())
}

fn main() {
    std::hint::black_box(dexreg_apply_items_st1 as *const () as usize);
    std::hint::black_box(dexreg_apply_items_st2 as *const () as usize);
    std::hint::black_box(dexreg_fee_gate_st1 as *const () as usize);
    std::hint::black_box(dexreg_fee_gate_st2 as *const () as usize);
    std::hint::black_box(map_get_user as *const () as usize);
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, offset_of, size_of};
    use dexreg_w2_ext::Clearinghouses;

    #[test]
    fn node115_struct_layouts_match_binary_offsets() {
        assert_eq!(size_of::<ErrKind>(), 112);
        assert_eq!(align_of::<ErrKind>(), 16);
        assert_eq!(size_of::<Ch>(), 0x510);
        assert_eq!(offset_of!(Ch, pdi), 0x50);
        assert_eq!(offset_of!(Ch, map_60), 0x60);
        assert_eq!(offset_of!(Ch, field_148), 0x148);
        assert_eq!(offset_of!(St, chs), 0x7c0);
        assert_eq!(offset_of!(St, fee_tracker), 0x7d8);
        assert_eq!(offset_of!(St2, chs), 0x1330);
        assert_eq!(offset_of!(St2, fee_tracker), 0x1348);
    }

    #[test]
    fn fee_gate_none_skips_clearinghouse_lookup_and_some_rejects_low_val() {
        let mut st = Box::new(St {
            pad0: [0; 0x7c0],
            chs: Clearinghouses(Vec::new()),
            fee_tracker: [0; 0x32e8],
        });
        let user = [0x11u8; 20];
        // opt = None bypasses chs.get(0) even when chs is empty
        assert!(dexreg_fee_gate_st1(&mut st, 0, &user, None).is_ok());

        // With 1 clearinghouse, compute_summary returns 0 <= 99_999_999 -> Err(E138)
        st.chs.0.push(Ch {
            pad0: [0; 0x50],
            pdi: 0,
            pad1: [0; 0x8],
            map_60: [0; 0xe8],
            field_148: [0; 0x3c8],
        });
        let marker = 1u8;
        let res = dexreg_fee_gate_st1(&mut st, 0, &user, Some(&marker));
        assert!(matches!(res, Err(ErrKind::E138)));
    }

    #[test]
    #[should_panic(expected = "E156")]
    fn apply_items_panics_on_out_of_bounds_pdi() {
        let mut st = Box::new(St {
            pad0: [0; 0x7c0],
            chs: Clearinghouses(Vec::new()),
            fee_tracker: [0; 0x32e8],
        });
        dexreg_apply_items_st1(&mut st, vec![(10_000, 1)]);
    }
}
