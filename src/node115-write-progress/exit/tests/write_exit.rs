use node115_write_exit::{AfterRelease, WriteExit, write_exit};
use node115_write_progress::advance;

#[test]
fn pending_can_release_without_resetting_the_pending_tag() {
    let p = advance(8, 4, 2, 0);
    assert_eq!(write_exit(&p, 0x80, 0, 1), Some(WriteExit::Suspend));
    assert_eq!(
        write_exit(&p, 0x100, 2, 1),
        Some(WriteExit::Release {
            tag: 3,
            count_after: 0,
            zero_helper: Some(0x5ce8da0),
            next: AfterRelease::PendingFallback,
        })
    );
}

#[test]
fn exhausted_slice_releases_only_at_the_next_length_test() {
    let p = advance(8, 4, 0, 4);
    assert_eq!(write_exit(&p, 1, 0, 1), None);
    let done = advance(p.pointer, p.remaining, 2, 0);
    assert_eq!(
        write_exit(&done, 1, 0, 1),
        Some(WriteExit::Release {
            tag: 1,
            count_after: 0,
            zero_helper: Some(0x5ce86d0),
            next: AfterRelease::WriteFinished,
        })
    );
}
