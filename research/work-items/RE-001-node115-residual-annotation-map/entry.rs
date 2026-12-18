// Only the row stride is established here. Keep the value opaque.
type Entries = L1Map<u64, [u64; 14]>;
fn main() {
    black_box(Entries::serialize::<&mut rmp_serde::Serializer<Vec<u8>>> as *const ());
}

#[test]
fn map_layout() {
    assert_eq!(std::mem::size_of::<(u64, [u64; 14])>(), 120);
    let row = (0u64, [1u64; 14]);
    for m in [Entries::Ring([row].into()), Entries::Tree([row].into())] {
        assert_eq!(rmp_serde::to_vec(&m).unwrap(), rmp_serde::to_vec(&[row]).unwrap());
    }
}
