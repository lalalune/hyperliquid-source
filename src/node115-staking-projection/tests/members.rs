use node115_staking_projection::project_members;

#[test]
fn sink_stops_on_first_wrapped_row() {
    let mut epoch = [0; 48];
    epoch[..32].copy_from_slice(&[3u64, 8, 2, 3].map(u64::to_le_bytes).concat());
    let mut slots = [0; 312];
    for i in 0..3 {
        slots[104 * i + 64] = i as u8;
    }
    let mut seen = Vec::new();
    let result = project_members(
        &epoch,
        |_| Some(&slots),
        |row| {
            seen.push(row.first[0]);
            (seen.len() < 2).then_some(())
        },
    );
    assert_eq!(result, None);
    assert_eq!(seen, [2, 0]);
    assert_eq!(
        project_members(&epoch, |_| Some(&slots[..311]), |_| panic!()),
        None
    );
}

#[test]
fn tree_exhaustion_is_a_local_error() {
    let mut epoch = [0; 48];
    epoch[..32].copy_from_slice(&[1u64 << 63, 8, 0, 1].map(u64::to_le_bytes).concat());
    assert_eq!(
        project_members(&epoch, |_| Some(&[0; 0x484]), |_| panic!()),
        None
    );
}
