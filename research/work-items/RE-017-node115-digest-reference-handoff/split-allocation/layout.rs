use node115_digest_reference_handoff::timer::HistoryRow;
use std::alloc::Layout;

fn main() {
    // The two split roots decrement 0x19999999999999a before unsigned jbe.
    const LAST: usize = 0x19999999999999a - 1;
    for count in [0, 1, LAST - 1, LAST, LAST + 1, 1 << 60, usize::MAX] {
        let layout = Layout::array::<HistoryRow>(count);
        println!("{count} {layout:?}");
        assert_eq!(layout.is_ok(), count <= LAST);
        if let Ok(row) = layout {
            assert_eq!((row.size(), row.align()), (count * 80, 8));
        }
    }
}
