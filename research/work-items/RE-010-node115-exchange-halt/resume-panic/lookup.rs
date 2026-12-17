use resume_debug::ResumeDebug;
use resume_error::ResumeError;
use resume_panic::{fail, Prefix};
use std::panic::{catch_unwind, AssertUnwindSafe};

impl std::fmt::Debug for L1Err {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            L1Err::UnknownPdi => ResumeDebug(ResumeError::InvalidDex).fmt(f),
            L1Err::Hip3Disabled => ResumeDebug(ResumeError::Disabled).fmt(f),
            _ => unreachable!("outside the two selected tags"),
        }
    }
}

#[test]
fn missing_dex() {
    let mut a = ExchangeCh7c0 {
        _pad0: [0; 0x90],
        field_90: [0; 8],
        _pad2: [0; 0x7c0 - 0x98],
        chs: vec![],
        field_7d8: [0; 8],
    };
    let mut b = ExchangeCh1330 {
        _pad0: [0; 0x90],
        field_90: [0; 8],
        _pad2: [0; 0x1330 - 0x98],
        chs: vec![],
        field_1348: [0; 8],
    };
    let original = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let err = L1Err::UnknownPdi;
    let message = catch_unwind(|| fail(Prefix(include_str!("prefix")), &err))
        .unwrap_err()
        .downcast::<String>()
        .unwrap();
    println!("panic={message}");
    for asset in [0, 9999, 10000, usize::MAX] {
        for wide in [false, true] {
            let actual = catch_unwind(AssertUnwindSafe(|| {
                if wide {
                    dex_ex_ch1330_hip3_check_308(&mut b, asset)
                } else {
                    dex_ex_ch7c0_hip3_check_308(&mut a, asset)
                }
            }))
            .err()
            .unwrap()
            .downcast::<String>()
            .unwrap();
            assert_eq!(message, actual);
        }
    }
    std::panic::set_hook(original);
}
