use node115_referral_code::{
    index::{referrer, Entry},
    volume::{Allocations, SnapshotError::*},
};

fn header(fields: [u64; 4]) -> Vec<u8> {
    fields.into_iter().flat_map(u64::to_le_bytes).collect()
}

#[test]
fn address_layout_and_last_byte() {
    let mut rows = [0xff; 208];
    rows[19] = 1;
    rows[123] = 0;
    let mut memory = Allocations::new();
    let h = header([2, 8, 1, 2]);
    assert_eq!(referrer(&h, &memory, &[255; 20]), Err(MissingAllocation));
    memory.insert(8, &rows[..207]);
    assert_eq!(referrer(&h, &memory, &[255; 20]), Err(Truncated));
    memory.insert(8, &rows);
    let mut key = [255; 20];
    key[19] = 1;
    assert_eq!(referrer(&h, &memory, &key), Ok(Entry::Occupied(1)));
    key[0] = 254;
    assert_eq!(referrer(&h, &memory, &key), Ok(Entry::Vacant(0)));
    for fields in [
        [2, 8, 2, 1],
        [2, 8, 0, 3],
        [1 << 63, 8, 0, 0],
        [u64::MAX, 8, 0, 1],
    ] {
        assert_eq!(referrer(&header(fields), &memory, &key), Err(InvalidLayout));
    }
}
