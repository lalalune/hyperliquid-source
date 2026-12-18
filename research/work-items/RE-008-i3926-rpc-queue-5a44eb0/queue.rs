// MIT. Probe the queue cleanup and the single-element cleanup it uses
// on unwind. The payload only models size, alignment and a fallible drop.
struct Pending([u64; 1344]);
impl Drop for Pending {
    #[inline(never)]
    fn drop(&mut self) {
        assert!(black_box(&self.0)[0] != 0);
    }
}

fn main() {
    // Keep a further unwind user so the Vec FDE is not last.
    black_box(std::ptr::drop_in_place::<(Vec<Box<Pending>>, String)> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<Vec<Box<Pending>>> as unsafe fn(_));
}
