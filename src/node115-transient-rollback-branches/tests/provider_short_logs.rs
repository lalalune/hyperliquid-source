use std::collections::BTreeMap;
use node115_transient_rollback_branches::rehash::{
    Guard,
    reserve::{
        AddressSeeds, CheckpointOwner, Image, JournalImage, LogDrop, RestoreState, TransientImages,
        frame::{FrameError, Undo},
    },
};

#[test]
fn provider_returns_short_logs_when_log_len_exceeds_slice() {
    let mut owner = CheckpointOwner {
        depth: 0,
        logs: &[],
        log_len: 0,
        secondary_len: 0,
        journal: JournalImage { records: &[], length: 0, spec: 3 },
    };
    let frame = owner.enter_frame().unwrap();
    frame.owner.log_len = 1;
    let mut outer_rows = [[0u8; 64]; 0];
    let mut outer_controls = [0u8; 0];
    let mut images = TransientImages {
        outer: Image {
            control: 0,
            rows: &mut outer_rows,
            guard: Guard { controls: &mut outer_controls, growth_left: 0, items: 0 },
        },
        inner: BTreeMap::new(),
    };
    let mut state = RestoreState {
        seeds: AddressSeeds { table: 0, shared: 0 },
        table_address: 0,
        stack_address: 0,
        tls_word: 0,
        load_bias: 0,
    };
    let undo = Undo {
        images: &mut images,
        state: &mut state,
        allocate: |_, _| None,
        release: |_| {},
        drop_log: |_: LogDrop<'_>| Ok(()),
        other: |_: &[u8; 88], _: bool| Ok(()),
    };
    let res = frame.provider(5, |_| Ok::<_, ()>([0; 3]), undo);
    assert!(matches!(res, Err(FrameError::ShortLogs)));
}
