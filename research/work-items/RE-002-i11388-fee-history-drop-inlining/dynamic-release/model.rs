// MIT. Observe call order without invoking a destructor or allocator.
fn main() {
    for mode in ["absent", "normal", "throw"] {
        for size in [0u64, 1, 7, 8, 15, 16, 17, 31, 32, 64, u64::MAX] {
            for alignment in [1u64, 2, 4, 8, 16, 17, 32, 64, 1 << 63] {
                let mut events = vec![];
                if mode != "absent" {
                    events.push("drop".to_owned());
                }
                if size != 0 {
                    let flags = if alignment <= size.min(16) {
                        0
                    } else {
                        alignment.trailing_zeros()
                    };
                    events.push(format!("release({size},{flags})"));
                }
                events.push(if mode == "throw" { "resume" } else { "return" }.to_owned());
                println!("{mode} {size} {alignment} {}", events.join("/"));
            }
        }
    }
}
