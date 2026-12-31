//! Native check against the repository's named-checkpoint types.
use node115_abci::state::named_checkpoint::CheckpointField;
use node115_abci::state::named_checkpoint_typed::{Error, decode_named_checkpoint};
use std::fs;
use std::mem::swap;

fn main() {
    let explicit = fs::read("explicit.rmp").unwrap();
    let canonical = fs::read("canonical.rmp").unwrap();
    let swapped = fs::read("swapped.rmp").unwrap();

    // The strict API checks canonical encoding after decoding.
    assert!(matches!(
        decode_named_checkpoint(&explicit),
        Err(Error::NonCanonical(CheckpointField::Locus {
            index: 1,
            key: "cls"
        }))
    ));
    let state = decode_named_checkpoint(&canonical).unwrap();
    let mut copy = state.clone();
    assert_eq!(copy.locus.cls.0.len(), 4);
    assert_eq!(copy.encode().unwrap(), canonical);
    let words = [
        (0xf6401a, 0, 0),
        (0xf6401a, 0, 0),
        (0xf6401a, 0, 1_000_000),
        (0xf6401a, 0, 999_000_000),
        (16580646, 11045, 678_000_000),
        (0xf6401a, 0, 0),
    ];
    for (i, n) in [0, 1, 64, 65].into_iter().enumerate() {
        let old = &state.locus.cls.0[i].oracle;
        let new = &copy.locus.cls.0[i].oracle;
        assert_ne!(old.prices.as_ptr(), new.prices.as_ptr());
        assert_eq!(new.prices.len(), 2);
        for (j, px) in new.prices.iter().flatten().enumerate() {
            let time = &px.last_update_time;
            assert_eq!(
                (time.date.packed, time.seconds_of_day, time.nanoseconds),
                words[j]
            );
            assert_eq!(px.px.0.get(), 100 + j as u64);
            assert_eq!(px.daily_px.0.get(), 300 + j as u64);
        }
        assert_eq!(
            [
                new.msoe.ema.len(),
                new.lmpe.len(),
                new.psro.len(),
                new.pmpo.len(),
                new.pmep.len(),
                new.mpcg.len(),
            ],
            [n; 6]
        );
        for j in 0..n as u64 {
            assert_eq!(new.msoe.ema[&(1 + j)].num.0, ((11 + j) as f64).to_bits());
            assert_eq!(new.lmpe[&(7 + j)].num.0, ((21 + j) as f64).to_bits());
            assert_eq!(new.psro[&(41 + j)], 168 + j);
            assert_eq!(new.pmpo[&(51 + j)].0.get(), 178 + j);
            assert_eq!(new.pmep[&(61 + j)].0.get(), 188 + j);
        }
    }
    let out = &mut copy.locus.cls.0[3].oracle;
    swap(&mut out.pmpo, &mut out.pmep);
    assert_eq!(copy.encode().unwrap(), swapped);
    drop(copy);
    assert_eq!(state.encode().unwrap(), canonical);
    println!(
        "Rust named codec: canonical and swapped files agree, explicit epochs rejected at cls"
    );
}
