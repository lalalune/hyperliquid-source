// A second array consumer with mutable slice on the left and an
// independent callback. The address of the root receiver never escapes.
fn bulk(values: &mut [u64], keys: [usize; 59]) -> Result<(), u8> {
    values.par_iter_mut().zip(keys.into_par_iter()).try_for_each(|(v, k)| {
        if k == 0 { Err(0) } else { *v = k as u64; Ok(()) }
    })
}
