#![forbid(unsafe_code)]
//! RE-009 #3910 Wave 3: Route<T> drop with real db::rocks_db::RocksDb (closing +0x2c 0x1697b60).
use db::rocks_db::RocksDb;
use node115_base::daily_liner::DailyLiner;
use node115_base::record_writer::RecordWriter;
use std::any::Any;
use std::collections::BTreeMap;
use std::hint::black_box;
use std::sync::Arc;

#[cfg(not(ctl_fake_db))]
pub type RouteDb = RocksDb;

#[cfg(ctl_fake_db)]
pub struct RouteDb {
    pub path: Vec<u8>,
    pub env: Box<dyn Send + Sync>,
}

pub struct Table {
    pub prefix: Vec<u8>,
    pub db: Arc<RouteDb>,
    pub kind: u8,
}

pub enum Writer {
    Disabled,
    Daily(DailyLiner),
    Pending,
}

pub type Rows72 = BTreeMap<([u64; 7],), [u64; 2]>;
pub type Rows48 = BTreeMap<[u32; 4], [u32; 8]>;

pub struct Route<T> {
    pub table: Table,
    pub writer: Writer,
    pub pending: Option<T>,
}

pub fn keep(
    writer: RecordWriter,
    liner: DailyLiner,
    rows: (Rows72, Rows48),
    routes: (Route<Rows72>, Route<Rows48>),
) {
    let all: Vec<Box<dyn Any>> = vec![
        Box::new(writer),
        Box::new(liner),
        Box::new(rows.0),
        Box::new(rows.1),
        Box::new(routes.0),
        Box::new(routes.1),
    ];
    black_box(all);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_entry_layouts_match_node115() {
        assert_eq!(std::mem::size_of::<([u64; 7], [u64; 2])>(), 72);
        assert_eq!(std::mem::size_of::<([u32; 4], [u32; 8])>(), 48);
        assert_eq!(std::mem::size_of::<Table>(), 40);
    }
}
