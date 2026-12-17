// Compile-only roots retaining the three instantiated framers and the
// timestamp serializer that is shared by all three.
#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub use source_base::{build_mode, cadence, liner_date, registration, time};
mod liner {
    include!("../../../src/node115-base/src/liner.rs");

    #[inline(never)]
    pub fn retain() {
        use std::{
            hint::black_box,
            io::{Error, Write},
            ptr::drop_in_place,
        };
        black_box(Liner::writer as *const ());
        black_box(BufWriter::<File>::flush as *const ());
        black_box(drop_in_place::<Error> as *const ());
        black_box(drop_in_place::<Option<BufWriter<File>>> as *const ());
    }
}
pub use liner::retain;

mod daily_liner {
    use crate::record_writer::RecordWriter;
    use chrono::NaiveDateTime;
    include!(env!("PRODUCTION_FRAME"));
}
#[path = "../../../src/node115-base/src/record_writer.rs"]
pub mod record_writer;

mod logs {
    use crate::record_writer::RecordWriter;
    use chrono::NaiveDateTime;
    use net_utils::tcp::{Direction, asynchronous::Key};
    use serde::{Serialize, Serializer};
    use std::hint::black_box;

    include!(env!("PRODUCTION_LOGS"));

    #[inline(never)]
    pub fn roots() {
        black_box(
            <NaiveDateTime as Serialize>::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>>
                as *const (),
        );
        type Writer<T> = fn(&mut RecordWriter, &NaiveDateTime, &(NaiveDateTime, T));
        black_box((
            write::<Vec<(RegistryKey, f64)>> as Writer<Vec<(RegistryKey, f64)>>,
            write::<Vec<(RegistryKey, u64, u64, f64)>> as Writer<Vec<(RegistryKey, u64, u64, f64)>>,
            write::<(u64, u64, f64)> as Writer<(u64, u64, f64)>,
        ));
    }
}
pub use logs::roots;

fn main() {
    roots();
    retain();
}
