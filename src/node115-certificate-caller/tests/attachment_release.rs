use node115_certificate_caller::{
    AttachmentBytes, AttachmentList, OwnerEvent::Storage, OwnerSnapshot,
};

fn owner(address: u64, strong: u64) -> OwnerSnapshot {
    OwnerSnapshot {
        address,
        strong,
        weak: 1,
    }
}

#[test]
fn transfer_or_shared_list_preserves_child_references() {
    for (tag, strong) in [(46, 1), (27, 2)] {
        let mut pair = [owner(8, 2), owner(16, strong)];
        let child = AttachmentBytes {
            owner: owner(24, 1),
            data: 32,
            capacity: 13,
        };
        let mut pool = [child];
        AttachmentList {
            data: 48,
            capacity: 2,
            entries: &[0],
            pool: &mut pool,
        }
        .adapt(&mut [0; 72], &[tag; 72], &mut pair, |_| panic!());
        assert_eq!(pool, [child]);
        assert_eq!(pair[1], owner(16, 1));
    }
}

#[test]
fn repeated_child_releases_at_last_position_before_list_storage() {
    let mut pool = [
        AttachmentBytes {
            owner: owner(24, 2),
            data: 32,
            capacity: 13,
        },
        AttachmentBytes {
            owner: owner(48, 1),
            data: 56,
            capacity: 0,
        },
    ];
    let mut events = vec![];
    AttachmentList {
        data: 64,
        capacity: 5,
        entries: &[0, 1, 0],
        pool: &mut pool,
    }
    .adapt(
        &mut [0; 72],
        &[27; 72],
        &mut [owner(8, 2), owner(16, 1)],
        |e| events.push(e),
    );
    assert_eq!(
        events,
        [(48, 40), (32, 13), (24, 40), (64, 200), (16, 40)]
            .map(|(address, size)| Storage { address, size })
    );
}
