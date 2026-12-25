#![forbid(unsafe_code)]

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    foundation_l1map_drops_w2_lib::run_all();
    foundation_l1map_drops_w2_lib::run_p06();
}

#[cfg(test)]
mod tests {
    #[test]
    fn driver_runs_cleanly_under_jemalloc() {
        foundation_l1map_drops_w2_lib::run_all();
    }
}
