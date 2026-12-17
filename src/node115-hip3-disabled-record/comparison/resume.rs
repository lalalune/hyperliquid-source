// Included by the resume-layout replay in the RE-001 HIP-3 comparison crate.
// Only the size and forcing of the cached value are in scope.
use std::collections::BTreeSet;

#[inline(never)]
pub fn check_4c8(set: &mut BTreeSet<usize>, asset: &usize) -> bool {
    set.remove(asset)
}

static LAZY_308: LazyLock<String> = LazyLock::new(String::new);

const _: () = {
    assert!(size_of::<Clearinghouse>() == 0x510);
    assert!(std::mem::offset_of!(Clearinghouse, field_4c8) == 0x4c8);
    assert!(std::mem::offset_of!(Clearinghouse, flag_468) == 0x468);
    assert!(std::mem::offset_of!(Clearinghouse, kind_niche) == 0x378);
};

#[cfg(test)]
mod tests {
    use super::*;

    fn row(niche: i64, state: u8) -> Clearinghouse {
        Clearinghouse {
            metas: vec![],
            _pad0: [0; 0x50 - 24],
            pdi: 0,
            field_58: 0,
            user_states: [0; 0x148 - 0x60],
            field_148: [0; 0x378 - 0x148],
            kind_niche: niche,
            _pad1: [0; 0x468 - 0x380],
            flag_468: state,
            flag_469: 1,
            _pad4: [0; 0x4a0 - 0x46a],
            schema: Box::new(ext::Hip3SchemaName {
                name: String::new(),
            }),
            _pad5: [0; 0x4c8 - 0x4a8],
            field_4c8: BTreeSet::from([0, 9999, 10000, 19999]),
            _pad6: [0; 0x510 - 0x4e0],
        }
    }

    #[test]
    fn resume() {
        // Run in a fresh test process so the once cell starts unforced.
        let mut ex = ExchangeCh7c0 {
            _pad0: [0; 0x90],
            field_90: [0; 8],
            _pad2: [0; 0x7c0 - 0x98],
            chs: vec![row(i64::MIN, 3), row(0, 0)],
            field_7d8: [0; 8],
        };
        let original = ex.chs[0].field_4c8.clone();
        for state in 1..=3 {
            ex.chs[1].flag_468 = state;
            assert!(matches!(
                dex_ex_ch7c0_hip3_check_308(&mut ex, 10000),
                CheckRes::Hip3Disabled
            ));
            assert_eq!(ex.chs[1].field_4c8, original);
        }
        ex.chs[1].flag_468 = 0;
        assert!(matches!(
            dex_ex_ch7c0_hip3_check_308(&mut ex, 10001),
            CheckRes::Ok
        ));
        assert!(LazyLock::get(&LAZY_308).is_none());
        for _ in 0..2 {
            assert!(matches!(
                dex_ex_ch7c0_hip3_check_308(&mut ex, 10000),
                CheckRes::Ok
            ));
            assert_eq!(ex.chs[1].field_4c8, BTreeSet::from([0, 9999, 19999]));
            assert_eq!(ex.chs[0].field_4c8, original);
            assert!(LazyLock::get(&LAZY_308).is_some());
        }
        assert!(matches!(
            dex_ex_ch7c0_hip3_check_308(&mut ex, 9999),
            CheckRes::Ok
        ));
        assert!(!ex.chs[0].field_4c8.contains(&9999));
        assert!(ex.chs[1].field_4c8.contains(&9999));

        let mut other = ExchangeCh1330 {
            _pad0: [0; 0x90],
            field_90: [0; 8],
            _pad2: [0; 0x1330 - 0x98],
            chs: vec![row(0, 0), row(1, 2)],
            field_1348: [0; 8],
        };
        assert!(matches!(
            dex_ex_ch1330_hip3_check_308(&mut other, 19999),
            CheckRes::Hip3Disabled
        ));
        assert_eq!(other.chs[1].field_4c8, original);
        other.chs[1].flag_468 = 0;
        assert!(matches!(
            dex_ex_ch1330_hip3_check_308(&mut other, 19999),
            CheckRes::Ok
        ));
        assert_eq!(other.chs[1].field_4c8, BTreeSet::from([0, 9999, 10000]));
        assert_eq!(other.chs[0].field_4c8, original);
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            dex_ex_ch1330_hip3_check_308(&mut other, 20000)
        }))
        .is_err());
    }
}
