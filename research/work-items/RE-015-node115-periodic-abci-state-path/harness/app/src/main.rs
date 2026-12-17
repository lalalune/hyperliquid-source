#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

const PERIODIC_ABCI_STATE_STATUSES: &str = "periodic_abci_state_statuses";

/// Candidate for node #115 0x38d8240 (470 B). NOT matched: best variant, recorded as a negative result.
#[inline(never)]
pub fn periodic_abci_state_paths(height: u64) -> (String, String) {
    let day = liner_date::Day(chrono::Utc::now().naive_local().date());
    (abci_paths::periodic_abci_state_path(height, liner_date::Day(day.0)), format!("{}/{}/{}", format!("{}/data/{}", global_constants::STATIC_CONFIG.cham_dir, PERIODIC_ABCI_STATE_STATUSES), day, height))
}

fn main() {
    let _ = std::hint::black_box(periodic_abci_state_paths(std::hint::black_box(7)));
}
