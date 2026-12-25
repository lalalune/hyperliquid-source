use crate::{lazy_mutex::*, occurrences::Site, time::calendar_hour};
use chrono::{NaiveDate, NaiveDateTime};
use rustc_hash::FxBuildHasher;
use std::collections::HashMap;
type Counts = HashMap<(Site, u8), (NaiveDate, usize), FxBuildHasher>;
static COUNTS: LazyMutex<Counts> = LazyMutex::new("crit_msg_counts", Counts::default);

pub fn count(site: Site, now: NaiveDateTime) -> Result<usize, Refused> {
    COUNTS.with(|counts| {
        let hour = calendar_hour(&now);
        let (date, n) = counts.entry((site, hour)).or_insert_with(|| (now.date(), 0));
        if *date != now.date() {
            *date = now.date();
            *n = 0;
        }
        *n = n.saturating_add(1);
        *n
    })
}
