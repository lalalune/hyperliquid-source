#[inline(never)]
fn drive<F: Future>(f: std::pin::Pin<&mut F>, cx: &mut std::task::Context<'_>) -> bool {
    match f.poll(cx) {
        std::task::Poll::Ready(value) => { drop(value); true }
        std::task::Poll::Pending => false,
    }
}

#[inline(never)]
fn extra<F: Future>(mut f: std::pin::Pin<&mut F>, cx: &mut std::task::Context<'_>) -> bool {
    f.as_mut().poll(cx).is_ready() || f.poll(cx).is_ready()
}

fn roots<F: Future>(_: &F) -> (*const (), *const ()) {
    (drive::<F> as *const (), extra::<F> as *const ())
}
