// Compiler-only uses of the range result, following archive-poll-drop.
pub fn users() {
    use std::ptr::drop_in_place as drop;
    use std::hint::black_box;
    use tokio::task::JoinError;
    use arch::Row;
    black_box(drop::<Row> as *const ());
    black_box(drop::<Vec<Row>> as *const ());
    black_box(drop::<Result<Vec<Row>, JoinError>> as *const ());
}
