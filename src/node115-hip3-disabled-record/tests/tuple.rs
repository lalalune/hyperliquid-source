use node115_hip3_disabled_record::{Mode, SubDeployerError, try_write_sub_deployers};

#[test]
fn failed_pair_stops_before_unresolved_value() {
    let mut schema = [0; 112];
    schema[80] = 1;
    schema[104] = 1;
    let mut row = [0; 32];
    row[0] = 9;
    row[8] = 1;
    row[24] = 1;
    let mut calls = 0;
    let result = try_write_sub_deployers(
        &schema,
        &row,
        Mode::Array,
        |_| panic!("late lookup"),
        |bytes| {
            calls += 1;
            if calls == 3 {
                assert_eq!(bytes, b"\xa9setOracle");
                Err([17u64, 42])
            } else {
                Ok(())
            }
        },
    );
    assert_eq!(calls, 3);
    assert_eq!(result, Err(SubDeployerError::Write([17, 42])));
    assert_eq!(
        try_write_sub_deployers(&schema, &row, Mode::Array, |_| None, |_| Ok::<_, ()>(())),
        Err(SubDeployerError::InvalidInput)
    );
}
