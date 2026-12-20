//! Release consumer built with overflow checks off and panic=abort.
#[path = "../../../src/bincode-fork/tests/support/growth.rs"]
pub mod growth;
use bincode_fork::{EncoderImpl, SizeWriter, standard};

fn main() {
    if let Some(line) = std::env::args().nth(1) {
        // The caller supplies the scalar growth row (or one mutated field).
        let row = growth::rows(std::iter::once(line.as_str())).next().unwrap();
        let f = &row.fields;
        assert_eq!(f[0], "vec_u64");
        let value = f[1].parse().unwrap();
        row.encode(
            f[2].parse().unwrap(),
            f[3].parse().unwrap(),
            4,
            standard(),
            |enc| enc.write_u64(value),
        );
        return;
    }
    growth::disable_child_core_dumps();
    for room in [3, 2] {
        let mut count = SizeWriter::with_initial(u64::MAX - room);
        let result = EncoderImpl::new(&mut count, standard()).write_u64(251);
        eprintln!(
            "spare={room} result={result:?} count={}",
            count.bytes_written
        );
    }
}
