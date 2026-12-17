#![forbid(unsafe_code)]

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    foundation_l1map_drops_w3_lib::run_all();
}

#[cfg(test)]
mod tests {
    #[test]
    fn driver_runs_cleanly_under_jemalloc() {
        foundation_l1map_drops_w3_lib::run_all();
    }
}
