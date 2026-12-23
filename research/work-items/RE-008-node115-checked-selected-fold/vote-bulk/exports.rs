// MIT. Keep both shared operations live through ThinLTO.
type Keys = std::collections::BTreeSet<[u8; 20]>;
#[unsafe(no_mangle)]
pub fn merge_keys(a: &mut Keys, b: &mut Keys) {
    node115_base::merge_keys(a, b)
}
#[unsafe(no_mangle)]
pub fn split_keys(a: &mut Keys, k: &[u8; 20]) -> Keys {
    node115_base::split_keys(a, k)
}
