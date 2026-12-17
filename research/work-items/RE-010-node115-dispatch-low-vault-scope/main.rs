use std::collections::BTreeSet;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(u16)]
pub enum ActionError {
    Opaque([u128; 6]),
    Text(String) = 0x10,
    Last = 0x1a1,
}

pub type Scope = Result<Option<BTreeSet<u64>>, ActionError>;

#[inline(never)]
pub fn create_vault_scope(_: &[u64; 4]) -> Scope {
    let mut groups = BTreeSet::new();
    groups.insert(0);
    Ok(Some(groups))
}

fn main() {
    std::hint::black_box(create_vault_scope as *const ());
}

#[test]
fn vault_scope_is_present_and_contains_only_group_zero() {
    for payload in [[0; 4], [u64::MAX; 4]] {
        assert!(matches!(create_vault_scope(&payload), Ok(Some(s)) if s == BTreeSet::from([0])));
    }
}
