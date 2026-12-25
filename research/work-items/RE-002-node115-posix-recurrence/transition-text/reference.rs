pub(crate) fn expected(text: &[u8], extended: bool) -> Option<crate::posix_recurrence::Transition> {
    use crate::posix_recurrence::{RuleDay as Day, Transition};
    let mut cursor = Cursor::new(text);
    let (rule, seconds) = RuleDay::parse(&mut cursor, extended).ok()?;
    let day = match rule {
        RuleDay::Julian1WithoutLeap(n) => Day::JulianSkippingLeap(n),
        RuleDay::Julian0WithLeap(n) => Day::JulianZeroBased(n),
        RuleDay::MonthWeekday {
            month,
            week,
            week_day,
        } => Day::MonthWeekday {
            month,
            week,
            weekday: week_day,
        },
    };
    cursor.is_empty().then_some(Transition { day, seconds })
}
