//! Links nothing: gives `probe` a final crate, so that ThinLTO inlines Formatter::write_str as in the node.
fn main() { println!("{} {}", probe::R_USER_STATE_4, probe::V_USER_STATE as *const _ as *const () as usize); }
