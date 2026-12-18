// ABI probe for the external spawn boundary. No supervision behavior claimed.
#[inline(never)]
pub fn launch(label: &'static str, work: Box<dyn FnOnce() + Send>) {
    std::thread::Builder::new()
        .name(label.to_owned())
        .spawn(work)
        .unwrap();
}
