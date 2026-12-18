// MIT. Independently selected layout probes; original node value type remains unknown.
#[unsafe(no_mangle)]
pub fn probe_a(m: &mut L1Map<(u64, bool), Value>, k: &(u64, bool), v: &Value) {
    *m.entry(*k).or_insert(v.clone()) = v.clone();
}
#[unsafe(no_mangle)]
pub fn probe_b(m: &mut L1Map<(u64, bool), Value>, k: &(u64, bool), v: &Value) -> usize {
    let _ = m.entry(*k).or_insert(v.clone());
    m.len()
}
#[unsafe(no_mangle)]
pub fn probe_c(m: &mut L1Map<(u64, bool), Value>, k: &(u64, bool), v: &Value) -> Value {
    m.entry(*k).or_insert(v.clone()).clone()
}
pub mod far {
    use super::*;
    #[unsafe(no_mangle)]
    pub fn probe_far(m: &mut L1Map<(u64, bool), Value>, k: &(u64, bool), v: &Value) {
        *m.entry(*k).or_insert(v.clone()) = v.clone();
    }
}
