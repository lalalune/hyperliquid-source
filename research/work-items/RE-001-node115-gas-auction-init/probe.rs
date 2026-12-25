// Clock adapted from RE-006-node115-orderbook-spot-system-order-match/lib_jem.rs (MIT).
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Clock {
    date: i32,
    seconds: u32,
    nanos: u32,
}
impl Clock {
    /// Days from the common era of a date packed as year, ordinal and flags.
    fn days(self) -> i32 {
        let mut year = (self.date >> 13) - 1;
        let mut days = 0;
        if year < 0 {
            let excess = 1 + (-year) / 400;
            year += excess * 400;
            days -= excess * 146_097;
        }
        let century = year / 100;
        days += ((year * 1461) >> 2) - century + (century >> 2);
        days + ((self.date as u32 >> 4) & 0x1ff) as i32
    }

    #[inline]
    fn subsec_millis(self) -> u32 {
        self.nanos / 1_000_000
    }

    #[inline]
    fn timestamp(self) -> i64 {
        (self.days() as i64 - 719_163) * 86_400 + self.seconds as i64
    }

    #[inline]
    fn timestamp_millis(self) -> i64 {
        let ms = self.subsec_millis();
        let as_ms = self.timestamp() * 1000;
        as_ms + ms as i64
    }

    #[inline]
    fn millis(self) -> u64 {
        self.timestamp_millis().max(0) as u64
    }
}
#[repr(C)]
pub struct GasAuction {
    end_gas: Option<u64>,
    duration: u64,
    bucket: u64,
    ratio: u64,
    start: u64,
    token: u64,
    min_gas: u64,
}
#[repr(u16)]
pub enum Reply {
    Reject = 341,
    Active(GasAuction) = 418,
}
#[unsafe(no_mangle)]
pub fn gas_auction(
    #[cfg(not(by_value))] now: &Clock,
    #[cfg(by_value)] now: Clock,
    secs: u64,
    initial: Option<u64>,
    token: u64,
    ratio: u64,
    min_gas: u64,
) -> Reply {
    let start = initial.unwrap_or(min_gas);
    if start < min_gas {
        return Reply::Reject;
    }
    let ms = secs.min(172_800) * 1000;
    let duration = if ms == 0 { 111_600_000 } else { ms };
    // The default above makes zero unreachable in both divisions.
    let year = 31_536_000_000u64.checked_div(duration).unwrap_or_default();
    let bucket = year.max(now.millis().checked_div(duration).unwrap_or_default());
    let ratio = if ratio == 0 { 2 } else { ratio };
    Reply::Active(GasAuction {
        end_gas: None,
        duration,
        bucket,
        ratio,
        start,
        token,
        min_gas,
    })
}
