fn main() {
    use std::{fs::File, hint::black_box, io::BufWriter, ptr::drop_in_place};
    black_box(drop_in_place::<Option<BufWriter<File>>> as *const ());
}
