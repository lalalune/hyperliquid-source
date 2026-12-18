use std::hint::black_box;
#[global_allocator]
static GLOBAL: jem_abi::Jemalloc = jem_abi::Jemalloc;

fn main() {
    black_box(serde_json::ser::quoted::<serde_json::ser::PrettyFormatter> as *const ());
}

#[test]
fn escaped() {
    for text in ["", "t", "a\t\r\n", "\0\u{1f}\"\\", "Δ"] {
        for cap in [0, 1, 2, 64] {
            let mut output = Vec::with_capacity(cap);
            serde_json::ser::quoted::<serde_json::ser::PrettyFormatter>(&mut output, text);
            assert_eq!(output, serde_json::to_vec(text).unwrap());
        }
    }
}
