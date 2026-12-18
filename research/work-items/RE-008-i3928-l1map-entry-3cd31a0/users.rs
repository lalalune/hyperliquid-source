// MIT. Independently selected layout probes; original node field names remain unknown.
type Value = ([u64; 2], L1Map<u64, [u64; 5]>);

#[unsafe(no_mangle)]
pub fn probe_a(m: &mut L1Map<[u8; 20], Value>, k: &[u8; 20], v: &Value) {
    *m.entry(*k).or_insert(v.clone()) = v.clone();
}

#[unsafe(no_mangle)]
pub fn probe_b(m: &mut L1Map<[u8; 20], Value>, k: &[u8; 20], v: &Value) -> usize {
    let _ = m.entry(*k).or_insert(v.clone());
    m.len()
}

#[unsafe(no_mangle)]
pub fn probe_c(m: &mut L1Map<[u8; 20], Value>, k: &[u8; 20], v: &Value) -> Value {
    m.entry(*k).or_insert(v.clone()).clone()
}

pub mod far {
    use super::*;

    #[unsafe(no_mangle)]
    pub fn probe_far(m: &mut L1Map<[u8; 20], Value>, k: &[u8; 20], v: &Value) {
        *m.entry(*k).or_insert(v.clone()) = v.clone();
    }
}

// A direct inner-entry user reproduces the target's out-of-line slice cleanup
// in the outer entry. It is codegen context, not a claim about another FDE.
#[unsafe(no_mangle)]
pub fn probe_inner(m: &mut L1Map<u64, [u64; 5]>, k: u64, v: &[u64; 5]) {
    *m.entry(k).or_insert(*v) = *v;
}
