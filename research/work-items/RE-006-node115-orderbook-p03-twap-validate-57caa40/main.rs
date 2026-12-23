use lib::*;
fn main() {
    let e: &ExL = unsafe { &*std::hint::black_box(64usize as *const ExL) };
    let m: &ExM = unsafe { &*std::hint::black_box(64usize as *const ExM) };
    let o: &Twap = unsafe { &*std::hint::black_box(640usize as *const Twap) };
    std::hint::black_box(mx_l::validate(o, &[1; 20], e).is_ok());
    std::hint::black_box(mx_m::validate(o, &[1; 20], m).is_ok());
    std::hint::black_box(mx_l::validate_perp(o, &[1; 20], e).is_ok());
}
