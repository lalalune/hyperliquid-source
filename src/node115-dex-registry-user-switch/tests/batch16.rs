// RE-010 #3920. Membership hit, selector 3. Only the active result fields.
#[derive(Debug, PartialEq)]
pub enum Outcome<T> {
    Forward(T),
    Reject(u16),
}

pub fn batch<T>(
    dex: u64,
    rows: &[[u8; 16]],
    allocation: (u64, u64), // capacity and opaque pointer
    mut resolve: impl FnMut(u32) -> Result<(u32, u64), u16>,
    submit: impl FnOnce(&[[u8; 16]]) -> T,
    release: impl FnOnce(u64, u64),
) -> Outcome<T> {
    let mut validate = || {
        if rows.len() > 10_000 {
            return Err(0x158);
        }
        for row in rows {
            let asset = u32::from_le_bytes(row[8..12].try_into().unwrap());
            let (kind, index) = resolve(asset)?;
            if kind == 1 {
                return Err(0x174);
            }
            if index / 10_000 != dex {
                return Err(0x156);
            }
        }
        Ok(())
    };
    let result = match validate() {
        Ok(()) => Outcome::Forward(submit(rows)),
        Err(tag) => Outcome::Reject(tag),
    };
    if allocation.0 != 0 {
        release(allocation.1, allocation.0.wrapping_mul(16));
    }
    result
}

#[test]
fn first_failure_stops_and_frees_reserved_capacity() {
    let mut visits = 0;
    let mut freed = None;
    let result = batch(
        1,
        &[[0; 16]; 3],
        (7, 25),
        |_| {
            visits += 1;
            Ok((if visits == 2 { 1 } else { 0 }, 10000))
        },
        |_| (),
        |ptr, size| freed = Some((ptr, size)),
    );
    assert_eq!(
        (result, visits, freed),
        (Outcome::Reject(0x174), 2, Some((25, 112)))
    );
}
