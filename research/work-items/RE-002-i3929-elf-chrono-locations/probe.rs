#![forbid(unsafe_code)]
use chrono::{
    DateTime, Datelike, FixedOffset, Local, NaiveDate, NaiveDateTime, NaiveTime, TimeDelta,
    TimeZone, Utc,
};
use std::hint::black_box as keep;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let s = keep("2026-01-01T12:00:00Z");
    let fmt = keep("%Y-%m-%dT%H:%M:%S%.3fZ");
    let d = keep(Utc::now().naive_utc());
    let local = Local.from_utc_datetime(&d);
    let offset = FixedOffset::east_opt(keep(3600)).unwrap();
    let fixed = local.with_timezone(&offset);
    keep(hl_chrono_fmt_probe::fmt_naive(&d));
    keep(format!(
        "{} {:?} {} {:?} {}",
        local,
        fixed,
        d,
        d,
        fixed.format(fmt)
    ));
    keep((
        fixed.to_rfc3339(),
        fixed.to_rfc2822(),
        fixed.timestamp_nanos_opt(),
    ));
    keep((d.date().iso_week(), d.date().ordinal(), d.date().weekday()));
    if let Err(err) = keep(DateTime::parse_from_rfc2822(s)) {
        keep(format!("{}", keep(err)));
    }
    let _ = keep(DateTime::parse_from_rfc3339(s));
    let _ = keep(DateTime::parse_from_str(s, fmt));
    let _ = keep(NaiveDateTime::parse_from_str(s, fmt));
    let _ = keep(s.parse::<NaiveDate>());
    let _ = keep(s.parse::<NaiveTime>());
    let _ = keep(s.parse::<DateTime<Utc>>());
    keep(Local.from_local_datetime(&d));
    let delta = keep(TimeDelta::milliseconds(123));
    keep(d - delta);
    keep(d.date() - delta);
    keep(d.date() + delta);
    keep(d.time() - delta);
    keep(chrono::NaiveDate::from_isoywd_opt(
        keep(2000),
        keep(1),
        d.weekday(),
    ));
    keep(fixed.naive_local());
    let n = keep(3usize);
    hl_chrono_fmt_probe::grow64(&mut Vec::new(), n);
    hl_chrono_fmt_probe::grow24(&mut Vec::new(), n);
}
