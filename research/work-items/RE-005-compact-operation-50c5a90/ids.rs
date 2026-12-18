#[derive(Serialize)]
pub struct Outcome(pub u64);
#[derive(Serialize)]
pub struct Question(pub u64);

#[inline(never)]
pub fn root<F: serde_json::ser::Formatter>() {
    std::hint::black_box(
        serde_json::ser::Compound::<&mut Vec<u8>, F>::ordinary::<u64>
            as fn(&mut _, &'static str, &_) -> _,
    );
}
