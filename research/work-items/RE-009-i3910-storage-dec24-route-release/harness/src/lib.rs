//! Drop of a database route with its record stream and pending rows (node #115, 0x2ddea30). Compiled, never run.
#![forbid(unsafe_code)]
use node115_base::daily_liner::DailyLiner;
use node115_base::record_writer::RecordWriter;
use route_db::Db;
use std::any::Any;
use std::collections::BTreeMap;
use std::hint::black_box;
use std::sync::Arc;

pub struct Table {
    pub prefix: Vec<u8>,
    pub db: Arc<Db>,
    pub kind: u8,
}

pub enum Writer {
    Disabled,
    Daily(DailyLiner),
    Pending,
}

/// Entries of 72 and 48 bytes. Only their sizes show in the node drops; the element types are stand-ins.
pub type Rows72 = BTreeMap<([u64; 7],), [u64; 2]>;
pub type Rows48 = BTreeMap<[u32; 4], [u32; 8]>;

pub struct Route<T> {
    pub table: Table,
    pub writer: Writer,
    pub pending: Option<T>,
}

/// Second users of the callees, which #115 also has, keep them out of line.
pub fn keep(writer: RecordWriter, liner: DailyLiner, rows: (Rows72, Rows48), routes: (Route<Rows72>, Route<Rows48>)) {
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
