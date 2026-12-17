#[inline(never)]
fn release(r: &mut Reply) {
    match r {
        Reply::Err(payload) => release_error(payload),
        other => release_other(other),
    }
}

#[inline(never)]
fn release_error(payload: &mut Error) {
    #[cfg(test)]
    cases::observe(payload as *mut Error as usize, true);
    if black_box(payload as *mut Error).is_null() {
        panic!()
    }
}

#[inline(never)]
fn release_other(reply: &mut Reply) {
    #[cfg(test)]
    cases::observe(reply as *mut Reply as usize, false);
    if black_box(reply as *mut Reply).is_null() {
        panic!()
    }
}
