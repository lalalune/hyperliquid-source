// RE-005 #115. Retain both decoder entry points and the shared sort host.
fn main() {
    #[cfg(not(private_call))]
    std::hint::black_box(Votes::decode::<SliceReader> as *const ());
    std::hint::black_box(RecordQc::decode::<SliceReader> as *const ());
    std::hint::black_box(read_vec::<SliceReader> as *const ());
    std::hint::black_box(host_sort as *const ());
}
