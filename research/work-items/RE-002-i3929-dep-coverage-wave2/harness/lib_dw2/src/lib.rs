#![forbid(unsafe_code)]
mod tok_harness;

pub fn exercise_all(raw: &[u8]) {
    let _ = std::hint::black_box(memchr::memrchr(std::hint::black_box(b':'), raw));
    let _ = std::hint::black_box(memchr::memrchr2(std::hint::black_box(b':'), std::hint::black_box(b','), raw));
    let _ = std::hint::black_box(memchr::memrchr3(std::hint::black_box(b':'), std::hint::black_box(b','), std::hint::black_box(b';'), raw));
    if std::hint::black_box(false) {
        tok_harness::run_tokio();
    }
}
