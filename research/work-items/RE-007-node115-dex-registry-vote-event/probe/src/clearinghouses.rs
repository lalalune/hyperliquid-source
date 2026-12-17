// The first clearinghouse unwrap is at the observed source coordinate.
// The vote caller uses the same types and inputs as the original probe.
#[inline(never)]
pub fn dexreg_vote(st: &St, ctx: &Ctx, req: &Req) -> Result<(), L1Error> {
    if !(req.amt < MAX_AMT) { return Err(L1Error::Amt(req.amt)); }
    let Some(h) = vote_step(&st.bridge, req, ctx, &st.cfg, st.time)? else { return Ok(()); };
    let a = req.amt as f64 / 1e6;
    let n = req.f20;
    let first = st.chs.first();
    let clearinghouse = first.ok_or(L1Error::NoCh);
    let ch0 = clearinghouse.unwrap();
    let ev = Ev::V0 { a, n, b: ch0.px as f64 / 1e6 };
    st.sink.emit(vec![req.user], st.time, h, ev);
    Ok(())
}
