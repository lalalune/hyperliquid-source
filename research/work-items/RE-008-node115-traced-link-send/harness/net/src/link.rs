//! Outgoing queue of a link.
use std::{sync::Arc, time::Instant};
use tokio::sync::mpsc::Sender;

pub type Frame = Arc<Vec<u8>>;
pub type Address = [u8; 20];

pub struct Timed {
    pub at: Instant,
    pub frame: Frame,
}

#[repr(C)]
pub struct Link {
    pub sender: Sender<Timed>,
    pub id: u64,
}
