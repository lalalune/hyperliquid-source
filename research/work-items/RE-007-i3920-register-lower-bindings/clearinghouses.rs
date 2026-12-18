// The registry lookup precedes the name guard in the target.
// This projection reuses the register-generic MIT reconstruction.
// Field names and the request type are inferred, not recovered source names.
// The error is eagerly constructed even on successful lookup.
// Keep the observed panic path and (11, 29) source coordinate.
// No captured bytes or node operands enter this Rust build.
#[inline(never)]
pub fn dexreg_register<S: Host>(st: &mut S, ctx: &mut u64, pdi: usize, arg: Arg20, name: &String) -> Result<u64, L1Error> {
    let entry = st.chs().get(pdi);
    let house = entry.ok_or(L1Error::UnknownPdi);
        let current = house.unwrap();
    let ch = current;
    if name.len() <= 100 {
        let x = ch.f58;
        let r = resolve(st.sub(), x, name)?;
        let req = Req { flag: None, arg, inner: Inner { a: Some(pdi), b: Some(pdi), x, r }, e: Extra::None };
        dexreg_submit(st, ctx, req, false)
    } else {
        Err(L1Error::NameTooLong(name as *const String as usize))
    }
}
