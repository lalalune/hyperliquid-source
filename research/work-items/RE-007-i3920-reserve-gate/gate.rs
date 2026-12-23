//! Read-only projection of the reserve check at node #115 VA 0x45294a0.
use std::mem::{offset_of, size_of, MaybeUninit};

/// Only the three observed words are interpreted.
#[repr(C)]
pub struct Row {
    before_records: MaybeUninit<[u8; 0x10]>,
    records: u64,
    before_metadata: MaybeUninit<[u8; 0x378 - 0x18]>,
    main_or_hip3: u64,
    before_used: MaybeUninit<[u8; 0x448 - 0x380]>,
    used: u64,
    after_used: MaybeUninit<[u8; 0x510 - 0x450]>,
}

const _: () = {
    assert!(size_of::<Row>() == 0x510);
    assert!(offset_of!(Row, records) == 0x10);
    assert!(offset_of!(Row, main_or_hip3) == 0x378);
    assert!(offset_of!(Row, used) == 0x448);
};

impl Row {
    pub fn new(records: u64, used: u64, main_or_hip3: u64) -> Self {
        Self {
            records,
            used,
            main_or_hip3,
            before_records: MaybeUninit::uninit(),
            before_metadata: MaybeUninit::uninit(),
            before_used: MaybeUninit::uninit(),
            after_used: MaybeUninit::uninit(),
        }
    }
}

use dexreg_ext::L1Err;

const _: () = {
    assert!(size_of::<Result<(), L1Err>>() == 0x70);
    assert!(std::mem::align_of::<Result<(), L1Err>>() == 0x10);
};

#[inline(never)]
pub fn check_reserve(row: &Row) -> Result<(), L1Err> {
    let used = row.used;
    if row.main_or_hip3 == 1 << 63 {
        return Err(L1Err::Msg(
            "reserve deployments not available for main dex".into(),
        ));
    }
    let eligible = row.records.saturating_sub(used).saturating_sub(3);
    if used >= 7 + eligible / 5 {
        return Err(L1Err::Msg("no reserve deployments remaining".into()));
    }
    Ok(())
}
