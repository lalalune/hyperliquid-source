use lib::*;
fn main() {
    let b: &mut Book = unsafe { &mut *std::hint::black_box(64usize as *mut Book) };
    
    let mut j = Vec::new();
    book::sweep_t591a800(b, &Ex([0; 8]), &mut j); book::sweep_t591ad20(b, &Ex([0; 8]), &mut j);
    std::hint::black_box(j.len());
}
