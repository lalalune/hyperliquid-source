use parking_lot::{Mutex, RwLock};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::hint::black_box;
use up::{L1Map, Liner, Line, NaiveDateTime};


pub struct Row {
    pub connection_count: usize,
    pub verified: bool,
}

#[inline(never)]
pub fn mark_verified(source: &Arc<RwLock<L1Map<Ipv4Addr, Row>>>, ip: Ipv4Addr, output: &Arc<Mutex<Liner>>) {
    {
        let mut log = output.lock();
        write(&mut log, ("marking node_ip as verified", ip));
    }
    if let Some(row) = source.write().get_mut(&ip) {
        row.verified = true;
    }
}

/// Opaque stand-in for the dated line writer (0x4e40010 in node 115).
#[inline(never)]
fn write<T: Line>(liner: &mut Liner, line: T) -> NaiveDateTime {
    let now = up::Utc::now().naive_utc();
    line.put(&mut liner.buf);
    liner.last = now;
    black_box(&liner);
    now
}
