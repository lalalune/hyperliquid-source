use std::any::Any;

type Payload = Box<dyn Any + Send>;

#[inline(never)]
pub fn message(payload: Payload) -> String {
    let text = payload
        .downcast_ref::<&str>()
        .map(|s| s.to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned());
    if let Some(s) = text {
        return s;
    }
    fallback(payload)
}

// Transfer ownership on this edge so cleanup runs within the fallback.
fn fallback(_payload: Payload) -> String {
    "Box<dyn Any>".to_string()
}
