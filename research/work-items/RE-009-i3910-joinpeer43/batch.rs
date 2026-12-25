// Keep the unrelated bulk job but drain an array into the zip. Its
// nominal receiver, closure and result types differ from the checkpoint.
fn bulk(keys: &[usize], values: [u64; 59]) -> Result<(), u8> {
    keys.par_iter().zip(values.into_par_iter()).try_for_each(|(&k, v)| {
        if k == 0 { Err(0) } else { black_box(v); Ok(()) }
    })
}
