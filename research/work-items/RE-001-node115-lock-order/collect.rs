use node115_base::lock_id::{
    CodeLocation,
    name::LockIdRef,
    order::{Conflict, Site, conflicts},
};

#[unsafe(no_mangle)]
pub fn collect_conflicts(held: &[Site], id: &LockIdRef, here: &CodeLocation) -> Vec<Conflict> {
    conflicts(held, id, here, edge::observe)
}

fn main() {
    std::hint::black_box(collect_conflicts as *const ());
}
