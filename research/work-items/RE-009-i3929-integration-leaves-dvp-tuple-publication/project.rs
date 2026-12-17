// Independently authored MIT. Safe projection of successful tuple publication.
// All 80 observed bytes are preserved, including incidental padding copies.
pub fn tuple_record(time: &[u8;12], payload: &[u8;64]) -> [u8;80] {
    let mut record = [0;80];
    record[..12].copy_from_slice(time);
    record[12..16].copy_from_slice(&payload[..4]);
    record[16..80].copy_from_slice(payload);
    record
}

// Requires a valid nonfull materialized ring. Refusal is this safe API's
// precondition check, not a recovered target error or growth implementation.
pub fn append_reserved(storage: &mut [[u8;80]], head: usize, count: &mut usize,
                       record: [u8;80]) -> Result<usize, ()> {
    let cap = storage.len();
    if cap == 0 || head >= cap || *count >= cap || cap > isize::MAX as usize / 80 {
        return Err(());
    }
    let sum = head + *count;
    let index = if sum < cap { sum } else { sum - cap };
    *count += 1;
    storage[index] = record;
    Ok(index)
}
