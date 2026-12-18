#[inline(never)]
fn admit(tc: Tc, validators: &Validators) -> Result<Tc, Error> {
    use timeout::Validate;
    tc.validate(validators)?;
    Ok(tc)
}
