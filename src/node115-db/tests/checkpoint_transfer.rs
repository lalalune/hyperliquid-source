use node115_db::rocks_db::checkpoint_transfer::{
    LiveFile::{Sst, Wal},
    transfer_live_files,
};
use std::io;

#[test]
fn link_tables_and_earlier_logs_but_copy_the_last_sorted_log() {
    let mut linked = vec![];
    let mut copied = vec![];
    transfer_live_files(
        [
            Sst { size: 1 },
            Wal {
                size: 2,
                last_in_sorted_list: false,
            },
            Wal {
                size: u64::MAX,
                last_in_sorted_list: true,
            },
        ]
        .into_iter()
        .enumerate(),
        |&id| {
            linked.push(id);
            Ok(())
        },
        |&id, size| {
            copied.push((id, size));
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(linked, [0, 1]);
    assert_eq!(copied, [(2, u64::MAX)]);
}

#[test]
fn last_accepted_log_can_precede_a_filtered_entry() {
    let mut linked = false;
    transfer_live_files(
        [(
            (),
            Wal {
                size: 0,
                last_in_sorted_list: false,
            },
        )],
        |_| {
            linked = true;
            Ok(())
        },
        |_, _| panic!("the original sorted position controls trim"),
    )
    .unwrap();
    assert!(linked);
}

#[test]
fn unsupported_link_copies_this_and_subsequent_rows_only_in_this_checkpoint() {
    for errno in [18, 95] {
        let mut linked = vec![];
        let mut copied = vec![];
        transfer_live_files(
            [
                Sst { size: 1 },
                Sst { size: 2 },
                Sst { size: 3 },
                Wal {
                    size: 4,
                    last_in_sorted_list: false,
                },
                Wal {
                    size: 0,
                    last_in_sorted_list: true,
                },
            ]
            .into_iter()
            .enumerate(),
            |&id| {
                linked.push(id);
                if id == 1 {
                    Err(io::Error::from_raw_os_error(errno))
                } else {
                    Ok(())
                }
            },
            |&id, size| {
                copied.push((id, size));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(linked, [0, 1]);
        assert_eq!(copied, [(1, 2), (2, 3), (3, 4), (4, 0)]);
    }
}

#[test]
fn other_link_failures_stop_without_copying() {
    for errno in [1, 2, 3, 5, 13, 17, 19, 28, 38, 94, 96, 116] {
        let err = transfer_live_files(
            [(0, Sst { size: 1 }), (1, Sst { size: 2 })],
            |&id| {
                assert_eq!(id, 0);
                Err(io::Error::from_raw_os_error(errno))
            },
            |_, _| panic!("unexpected fallback for errno {errno}"),
        )
        .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(errno));
    }
}

#[test]
fn copy_error_is_terminal_even_when_it_is_enotsup() {
    let err = transfer_live_files(
        [(0, Sst { size: 1 }), (1, Sst { size: 2 })],
        |_| Err(io::Error::from_raw_os_error(18)),
        |&id, _| {
            assert_eq!(id, 0);
            Err(io::Error::from_raw_os_error(95))
        },
    )
    .unwrap_err();
    assert_eq!(err.raw_os_error(), Some(95));
}
