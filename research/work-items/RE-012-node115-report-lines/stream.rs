// Compile-only stream roots in the same module as the lazy file opener.
// Keep the by-reference destructor and the append and flush boundaries.
#![forbid(unsafe_code)]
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
#[path = "../../../src/node115-base/src/daily_liner.rs"]
pub mod daily_liner;
#[path = "../../../src/node115-base/src/record_writer.rs"]
pub mod record_writer;
