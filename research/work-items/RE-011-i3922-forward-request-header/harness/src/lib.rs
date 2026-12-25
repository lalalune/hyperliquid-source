// MIT. Keep a second HeaderMap user in an upstream crate.
use http::header::{HeaderValue, OccupiedEntry};
pub fn another_value(mut e: OccupiedEntry<'_, HeaderValue>, value: HeaderValue) {
    e.append(value);
}
