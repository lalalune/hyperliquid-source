// MIT. Layout probe for a 224-byte keyed row. Names do not imply field semantics.
#[repr(C)]
pub struct RowData(
    Option<u64>,
    [u64; 4],
    Vec<u64>,
    [u64; 2],
    Option<Vec<[u8; 32]>>,
    [u64; 11],
);

#[repr(transparent)]
pub struct Owned<T>(std::mem::ManuallyDrop<T>);

// The two vector fields own only plain data. The non-unwinding boundary
// models the observed cleanup leaf, with no secondary panic landing pad.
#[inline(never)]
extern "C" fn free_row<T>(row: &mut std::mem::ManuallyDrop<T>) {
    // SAFETY: called only by Owned::drop. The wrapper suppresses automatic drop.
    unsafe { std::mem::ManuallyDrop::drop(row) }
}

impl<T> Drop for Owned<T> {
    #[inline(always)]
    fn drop(&mut self) {
        free_row(&mut self.0);
    }
}

type Row = Owned<RowData>;
type Trigger = Result<(Row, [u64; 2]), Row>;
const _: () = {
    assert!(std::mem::offset_of!(RowData, 2) == 0x30);
    assert!(std::mem::offset_of!(RowData, 4) == 0x58);
    assert!(std::mem::size_of::<Option<Trigger>>() == 216);
    assert!(std::mem::size_of::<(u64, Trigger)>() == 224);
};
