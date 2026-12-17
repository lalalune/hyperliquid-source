use node115_base::calendar_hour::calendar_hour;

#[test]
fn hour_of_day() {
    let t = chrono::DateTime::from_timestamp(13 * 3600 + 59 * 60 + 59, 0).unwrap().naive_utc();
    assert_eq!(calendar_hour(&t), 13);
    let t = chrono::DateTime::from_timestamp(86_399, 999_999_999).unwrap().naive_utc();
    assert_eq!(calendar_hour(&t), 23);
    assert_eq!(calendar_hour(&t), node115_base::time::calendar_hour(&t));
}
