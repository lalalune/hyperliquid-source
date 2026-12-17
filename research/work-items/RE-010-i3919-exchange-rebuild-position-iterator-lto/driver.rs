// MIT. Keep the existing independently authored iterator reachable through ThinLTO.
extern crate positions;
fn main() {
    std::hint::black_box(<positions::Positions as Iterator>::next as *const ());
}
