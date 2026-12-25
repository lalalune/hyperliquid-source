#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone, Copy)]
pub struct CancelByCloid {
    pub asset: u32,
    pub cloid: [u8; 16],
}

#[derive(Clone)]
pub struct UnvalidatedCollection<T>(pub T);

#[derive(Clone)]
pub struct CancelByCloidAction {
    pub cancels: UnvalidatedCollection<Vec<CancelByCloid>>,
    pub f: bool,
}

#[inline(never)]
fn copy_action(action: &CancelByCloidAction) -> CancelByCloidAction {
    #[cfg(control)]
    let rows = action.cancels.0.clone();
    #[cfg(not(control))]
    let rows = action.cancels.0.as_slice().to_vec();
    CancelByCloidAction {
        cancels: UnvalidatedCollection(rows),
        f: action.f,
    }
}

fn main() {
    let action = CancelByCloidAction {
        cancels: UnvalidatedCollection(Vec::new()),
        f: false,
    };
    std::hint::black_box(copy_action(std::hint::black_box(&action)));
}
