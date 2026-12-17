fn main() {
    use std::panic::{catch_unwind, AssertUnwindSafe};

    std::panic::set_hook(Box::new(|_| {}));
    let mut a = ExchangeCh7c0 {
        _pad0: [0; 0x90],
        field_90: [0; 8],
        _pad2: [0; 0x7c0 - 0x98],
        chs: vec![tests::row(0, 1)],
        field_7d8: [0; 8],
    };
    let mut b = ExchangeCh1330 {
        _pad0: [0; 0x90],
        field_90: [0; 8],
        _pad2: [0; 0x1330 - 0x98],
        chs: vec![tests::row(0, 0)],
        field_1348: [0; 8],
    };
    let invalid = std::env::args_os().nth(1).unwrap() == "--bad";
    assert!(matches!(
        dex_ex_ch7c0_hip3_check_308(&mut a, 0),
        CheckRes::Hip3Disabled
    ));
    assert!(a.chs[0].field_4c8.contains(&0));
    assert!(matches!(
        dex_ex_ch1330_hip3_check_308(&mut b, 1),
        CheckRes::Ok
    ));
    assert!(LazyLock::get(&LAZY_308).is_none());
    a.chs[0].flag_468 = 0;
    let hit = catch_unwind(AssertUnwindSafe(|| dex_ex_ch7c0_hip3_check_308(&mut a, 0)));
    assert!(!a.chs[0].field_4c8.contains(&0));
    assert!(matches!(
        dex_ex_ch7c0_hip3_check_308(&mut a, 0),
        CheckRes::Ok
    ));
    let second = catch_unwind(AssertUnwindSafe(|| {
        dex_ex_ch1330_hip3_check_308(&mut b, 9999)
    }));
    assert!(!b.chs[0].field_4c8.contains(&9999));
    if invalid {
        let first = hit.err().unwrap();
        if std::env::args_os().nth(2).unwrap() == "/opt/cham/" {
            assert_eq!(
                first.downcast_ref::<&str>(),
                Some(&"assertion failed: !arg.ends_with('/')")
            );
        }
        let poison = second.err().unwrap();
        let reason = poison
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| poison.downcast_ref::<String>().map(String::as_str))
            .unwrap();
        assert!(reason.contains("poisoned"));
        assert!(LazyLock::get(&LAZY_308).is_none());
        println!("first panic, repeat miss OK, other layout poisoned, both keys absent");
    } else {
        assert!(matches!(hit, Ok(CheckRes::Ok)) && matches!(second, Ok(CheckRes::Ok)));
        println!("summary {:?}", LazyLock::get(&LAZY_308).unwrap());
    }
}
