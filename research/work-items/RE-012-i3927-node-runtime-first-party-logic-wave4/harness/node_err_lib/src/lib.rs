#![forbid(unsafe_code)]
use error::ArcInner;
use std::sync::Arc;

#[inline(never)]
pub fn keep_arc(x: Arc<ArcInner>) -> Box<dyn std::any::Any> {
    Box::new(x)
}
