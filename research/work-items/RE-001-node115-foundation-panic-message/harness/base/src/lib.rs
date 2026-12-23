//! Node #115 base/src/lu.rs: text of a worker thread's panic payload (0x1561f10).
use std::any::Any;

/// The monitor of a supervised thread puts this text in its exit report.
#[inline(never)]
pub fn panic_message(payload: Box<dyn Any + Send>) -> String {
    payload
        .downcast_ref::<&str>()
        .map(ToString::to_string)
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(move || format!("{payload:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn borrowed_owned_and_opaque_payloads() {
        assert_eq!(panic_message(Box::new("borrowed")), "borrowed");
        assert_eq!(panic_message(Box::new("")), "");
        assert_eq!(panic_message(Box::new(String::from("owned"))), "owned");
        assert_eq!(panic_message(Box::new(String::new())), "");
        assert_eq!(panic_message(Box::new(17u32)), "Any { .. }");
    }

    #[test]
    fn payload_is_dropped_once_on_every_path() {
        use std::sync::Arc;
        let seen = Arc::new(());
        panic_message(Box::new(seen.clone()));
        assert_eq!(Arc::strong_count(&seen), 1);
    }
}
