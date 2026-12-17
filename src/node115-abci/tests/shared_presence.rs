use node115_abci::abci_hash::encode_reduction_tree;
use node115_abci::shared_presence::project_shared_presence;

fn fixture(tag: u32, fixed: u8, count: Option<usize>) -> ([u8; 0xb2], Vec<[u8; 32]>) {
    let mut payload = [0xa5; 0xb2];
    payload[..4].copy_from_slice(&tag.to_le_bytes());
    payload[8..16].fill(0);
    payload[0xa1] = fixed;
    for (i, b) in payload[0xa2..].iter_mut().enumerate() {
        *b = i as u8;
    }
    let Some(n) = count else {
        payload[0x58..0x60].copy_from_slice(&(1u64 << 63).to_le_bytes());
        return (payload, vec![]);
    };
    payload[0x58..0x60].copy_from_slice(&(n as u64).to_le_bytes());
    payload[0x60..0x68].copy_from_slice(&0x11223344u64.to_le_bytes());
    payload[0x68..0x70].copy_from_slice(&(n as u64).to_le_bytes());
    payload[0x70..0x78].copy_from_slice(&0x010203u64.to_le_bytes());
    for (i, b) in payload[0x78..0x8c].iter_mut().enumerate() {
        *b = i as u8;
    }
    let records = (0..n)
        .map(|i| {
            let mut record = [0xa5; 32];
            record[..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
            for (j, b) in record[8..28].iter_mut().enumerate() {
                *b = (i + j) as u8;
            }
            record
        })
        .collect();
    (payload, records)
}

#[test]
fn compares_all_three_subtrees_including_grouped_vector_lanes() {
    let refs = include_str!(
        "../../../research/work-items/RE-009-node115-shared-presence-subtrees/oracle.hex"
    );
    let cases = [
        (0, 0, None),
        (257, 1, Some(0)),
        (1, 2, Some(1)),
        (1, 1, Some(2)),
        (1, 1, Some(1639)),
    ];
    assert_eq!(refs.lines().count(), cases.len());
    for ((tag, fixed, n), expected) in cases.into_iter().zip(refs.lines()) {
        let (payload, records) = fixture(tag, fixed, n);
        let rows = project_shared_presence(&payload, |address, count| {
            assert!(count > 0);
            assert_eq!(Some(count), n);
            assert_eq!(address, 0x11223344);
            Some(&records)
        })
        .unwrap();
        let bytes: Vec<u8> = (0..expected.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&expected[i..i + 2], 16).unwrap())
            .collect();
        assert_eq!(encode_reduction_tree(&rows).unwrap(), bytes);
    }
}

#[test]
fn requires_the_referenced_vector_only_when_visited() {
    for n in [None, Some(0)] {
        let (payload, _) = fixture(1, 1, n);
        assert!(project_shared_presence(&payload, |_, _| panic!("unused vector")).is_some());
    }
    let (payload, mut records) = fixture(1, 1, Some(2));
    assert!(project_shared_presence(&payload, |_, _| None).is_none());
    assert!(project_shared_presence(&payload, |_, _| Some(&records[..1])).is_none());
    let before = project_shared_presence(&payload, |_, _| Some(&records)).unwrap();
    records[1][31] ^= 0xff;
    assert_eq!(
        project_shared_presence(&payload, |_, _| Some(&records)).unwrap(),
        before
    );
    records.reverse();
    assert_ne!(
        project_shared_presence(&payload, |_, _| Some(&records)).unwrap(),
        before
    );
}
