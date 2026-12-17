// Same draw through rand::random::<u32>(); expected to give the same bytes as draw.rs.
#[inline(never)]
pub fn random_u32() -> u32 {
    rand::random()
}
