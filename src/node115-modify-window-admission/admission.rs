//! Decisions inside 0x5591630 after identity resolution. Fields are raw words,
//! with no assumptions about the set of classes produced by the lookup.
use super::{update_pair, PackedTime, Window, ZeroPeriod};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    Direct,
    Windows,
    ClassTwoTransfer,
}

/// Select the first operation. The last four arguments correspond to *r9,
/// state+0x4e1f, rcx and r8 at the indicated load or entry point.
pub fn route(
    class: u8,
    flag_7b8: u8,
    flag_7b9: u8,
    descriptor: u64,
    transfer_flag: u8,
    mode: u64,
    index: u64,
) -> Route {
    match class {
        4 if flag_7b8 & 1 != 0 => Route::Direct,
        4 => Route::Windows,
        _ if flag_7b9 & 1 != 0 => Route::Direct,
        0 | 1 => Route::Direct,
        2 if descriptor as u32 >= 2 && transfer_flag & 1 != 0 && mode & 1 == 0 && index != 0 => {
            Route::ClassTwoTransfer
        }
        2 => Route::Direct,
        _ => Route::Windows,
    }
}

/// Only for ClassTwoTransfer, after 0x559d110 returns normally.
/// The native code reloads the byte and compares all eight bits this time.
pub fn class_two_reverse_required(reloaded_transfer_flag: u8) -> bool {
    reloaded_transfer_flag == 1
}

/// State touched by the Windows route before mode/index resolution.
/// The two counters belong to different objects in the target.
#[derive(Debug, PartialEq, Eq)]
pub struct Admission<'a> {
    pub windows: &'a mut [Window; 2],
    pub entry_count: &'a mut u64,
    pub state_count: &'a mut u64,
}

impl Admission<'_> {
    /// False selects status 0x186. True continues to argument preparation,
    /// before any placement result is available.
    pub fn apply(
        &mut self,
        now: PackedTime,
        periods: [u64; 2],
        maxima: [u64; 2],
    ) -> Result<bool, ZeroPeriod> {
        let admitted = update_pair(self.windows, now, periods, maxima)?;
        if admitted {
            *self.entry_count = self.entry_count.saturating_add(1);
            *self.state_count = self.state_count.saturating_add(1);
        }
        Ok(admitted)
    }
}

/// First branch of 0x55806e0 and 0x5580d10. The lookup returns the
/// selected row's +0x38 counter, after the global attempt is charged.
/// True means the native result is complete. False leaves the output
/// untouched for the subsequent account checks.
pub fn begin_transfer<'a>(
    attempts: &mut u64,
    lookup: impl FnOnce() -> &'a mut u64,
    source: [u64; 2],
    destination: [u64; 2],
    result: &mut [u8; 16],
) -> bool {
    *attempts = attempts.saturating_add(1);
    let user_attempts = lookup();
    *user_attempts = user_attempts.saturating_add(1);
    if source[0] != destination[0] || (source[0] != 0 && source[1] != destination[1]) {
        return false;
    }
    result[8..].fill(0);
    result[..2].copy_from_slice(&0x1a2_u16.to_le_bytes());
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn class_two_checks_low_descriptor_and_reloads_flag() {
        let select = |word, flag| route(2, 1, 0, word, flag, 2, 1 << 32);
        assert_eq!(select(0x1_0000_0001, 1), Route::Direct);
        assert_eq!(select(0x1_0000_0002, 3), Route::ClassTwoTransfer);
        assert!(!class_two_reverse_required(3));
        assert!(class_two_reverse_required(1));
    }

    #[test]
    fn second_alone_can_admit_and_charge_both_counters() {
        let now = PackedTime {
            year_ordinal_flags: 0xf6401a,
            seconds: 0,
            nanos: 0,
        };
        let mut windows = [Window {
            count: 0,
            time: now,
        }; 2];
        let (mut entry, mut state) = (u64::MAX, 7);
        let mut admission = Admission {
            windows: &mut windows,
            entry_count: &mut entry,
            state_count: &mut state,
        };
        assert_eq!(admission.apply(now, [1, 2], [0, 1]), Ok(true));
        assert_eq!(
            (*admission.entry_count, *admission.state_count),
            (u64::MAX, 8)
        );
        assert_eq!(admission.apply(now, [1, 2], [0, 1]), Ok(false));
        assert_eq!(windows.map(|w| w.count), [2, 2]);
        assert_eq!((entry, state), (u64::MAX, 8));
    }

    #[test]
    fn zero_tag_ignores_payload_and_preserves_result_padding() {
        let (mut state, mut row) = (u64::MAX, 9);
        let mut out = [0xa5; 16];
        assert!(begin_transfer(
            &mut state,
            || &mut row,
            [0, 7],
            [0, 8],
            &mut out,
        ));
        assert_eq!((state, row), (u64::MAX, 10));
        assert_eq!(&out[..2], &[0xa2, 1]);
        assert_eq!(&out[2..8], &[0xa5; 6]);
        assert_eq!(&out[8..], &[0; 8]);
    }

    #[test]
    fn distinct_payload_continues_after_charges() {
        let (mut state, mut row) = (0, u64::MAX);
        let mut out = [0x77; 16];
        assert!(!begin_transfer(
            &mut state,
            || &mut row,
            [1, 0],
            [1, 1 << 32],
            &mut out,
        ));
        assert_eq!((state, row, out), (1, u64::MAX, [0x77; 16]));
    }
}
