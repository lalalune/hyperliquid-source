// RE-010 wave 5 source sections, spliced into the central-wrapper sources by verify.py.
// ---- batch keys
            let keys = {
                let rows = &$act.0;
                if rows.len().min(10001) == 10001 {
                    Err(ActionError::TooLong(rows as *const _ as usize))
                } else {
                    let it = (rows.iter(), &*$ex);
                    collect_keys(it)
                }?
            };
// ---- batch sink
#[inline(never)]
pub fn sink_val<const N: usize, T>(a: &T, mut user: User, ex: &mut Exchange) -> ActionResultWrap {
    if black_box(false) {
        panic!("handler")
    }
    black_box((N, a, &mut user, ex));
    black_box(Ok(Success::Unit))
}
// ---- multi_sig
#[inline(never)]
fn router(ex: &mut Exchange, force: u8, index: u8, action: &inner::Tag, user: &User) -> ActionResultWrap {
    if black_box(false) {
        panic!("router")
    }
    black_box((ex, force, index, action as *const _ as usize, user));
    black_box(Ok(Success::Unit))
}
handler!(route_52(ex, user, act: Multi) classify(&act.inner),
    choose::<52, _>(act, ex), router(ex, 0, act.inner.index(), &act.inner, user));
