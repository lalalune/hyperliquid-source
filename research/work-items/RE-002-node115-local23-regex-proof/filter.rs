// Only the diagnostic macro is supplied by the harness.
macro_rules! warn { ($($arg:tt)*) => { panic!($($arg)*) } }
#[path = "../../../src/node115-db/vendor/bindgen-0.65.1/regex_set.rs"]
mod regex_set;

fn main() {
    let pattern = std::env::args().nth(1).unwrap();
    for record in [false, true] {
        let mut set = regex_set::RegexSet::new();
        set.insert(&pattern);
        set.build(record);
        assert!(set.matches("max_align_t"));
        assert!(!set.matches("max_align_t_extra"));
        assert!(!set.matches("rocksdb_writebatch_t"));
        let mut corrupt = regex_set::RegexSet::new();
        corrupt.insert(format!("{pattern}|rocksdb_writebatch_t"));
        corrupt.build(record);
        assert!(corrupt.matches("rocksdb_writebatch_t"));
        println!("record={record} excluded=max_align_t retained=max_align_t_extra,rocksdb_writebatch_t altered=excluded-batch");
    }
}
