use std::hint::black_box as bb;
fn main(){
    bb(bole::one as *const ());bb(bole::two as *const ());
    bole::company::keep();
}
