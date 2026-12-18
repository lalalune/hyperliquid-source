use alt_state_decode::exch::{Annotation, Perp};
use small_map::SmallMap;

#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Annotations = SmallMap<Perp, Annotation>;
const _: () = assert!(size_of::<(Perp, Annotation)>() == 120);
fn main() {
    let data: &[u8] = std::hint::black_box(&[]);
    drop(std::hint::black_box(rmp_serde::from_slice::<Annotations>(data)));
    #[cfg(with_rows)]
    drop(std::hint::black_box(rmp_serde::from_slice::<Vec<(Perp, Annotation)>>(data)));
}
