#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
mod file_value;
mod limited_display;
use file_value::FileValue;
use limited_display::LimitedDisplay;
use report::{report, Fields};
// Only the two offsets are established. The intervening bytes are opaque.
#[repr(C)]
pub struct Record<T> {
    pub prefix: u64,
    pub value: T,
    pub error: Option<anyhow::Error>,
}
type Value = [u64; 15];
#[no_mangle]
pub fn read_value<'a>(input: &FileValue<'a, Record<Value>, Value>) -> &'a Value {
    input.resolve(
        |rec| (&rec.value, rec.error.as_ref()),
        |error| {
            report(
                Fields(None, 0, 0, 0, 0, 0, 0),
                format_args!(
                    "{}",
                    LimitedDisplay(format_args!(
                        "Last load of FileModTimeTracker failed: {error}"
                    ))
                ),
            )
        },
    )
}
