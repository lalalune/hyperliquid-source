use node115_abci::state::named_checkpoint::{CheckpointField, encode_named_checkpoint};

const EXPECTED: &[u8] = include_bytes!(
    "../../../research/work-items/RE-009-node115-abci-closure/named-checkpoint/index-values.rmp"
);

#[test]
fn both_layouts_have_the_same_named_envelope() {
    let mut next = 0;
    let mut msc = Vec::new();
    let result = encode_named_checkpoint(|field, buf| {
        let (index, key) = match field {
            CheckpointField::Locus { index, key } => (index, key),
            CheckpointField::Exchange { slot, key } => (slot + 15, key),
        };
        assert_eq!(next, index);
        assert!(buf.ends_with(key.as_bytes()));
        if key == "msc" {
            msc.push(index);
        }
        next += 1;
        buf.push(index as u8);
        Ok::<(), ()>(())
    });
    assert_eq!(next, 74);
    assert_eq!(msc, [15, 73]);
    assert_eq!(result.unwrap(), EXPECTED);
}

#[test]
fn stops_at_the_first_failing_child_even_after_partial_output() {
    for fail in 0..74 {
        let mut calls = 0;
        let result = encode_named_checkpoint(|_, out| {
            out.push(0xc0);
            calls += 1;
            if calls == fail + 1 {
                return Err(fail);
            }
            Ok(())
        });
        assert_eq!(result, Err(fail));
        assert_eq!(calls, fail + 1);
    }
}
