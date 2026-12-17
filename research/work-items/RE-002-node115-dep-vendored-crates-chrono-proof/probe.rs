use chrono::NaiveDate;

#[no_mangle]
pub fn on_or_after_epoch_date(date: NaiveDate) -> bool {
    date >= const { NaiveDate::from_ymd_opt(1970, 1, 1).unwrap() }
}

#[no_mangle]
pub fn strictly_after_epoch_date(date: NaiveDate) -> bool {
    date > const { NaiveDate::from_ymd_opt(1970, 1, 1).unwrap() }
}
