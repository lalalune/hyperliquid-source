//! Caller-specific value witnesses for #115 L1Map. These types are internal to
//! the tests because the surrounding callers belong to other components.
use chrono::NaiveDateTime;

#[derive(Debug, Default, PartialEq)]
pub struct CountedTime {
    pub time: Option<NaiveDateTime>,
    pub count: u64,
}

#[derive(Debug, PartialEq)]
pub struct RelativeDifference {
    pub numerator: f64,
    pub denominator: f64,
    pub period: f64,
    pub time: Option<NaiveDateTime>,
    pub count: u64,
}

impl Default for RelativeDifference {
    fn default() -> Self {
        Self {
            numerator: 0.,
            denominator: 0.,
            period: 120.,
            time: None,
            count: 0,
        }
    }
}
