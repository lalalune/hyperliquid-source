
// MIT. Compile with the eight-slot record from the flush-records probe.
#[unsafe(no_mangle)]
pub fn clear(records: &mut Vec<Record>) {
    records.clear()
}
