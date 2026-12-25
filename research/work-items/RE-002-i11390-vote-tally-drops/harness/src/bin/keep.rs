#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Never run: it only keeps the compared functions in the link.
fn main() {
    vote_tally::votes();
    #[cfg(not(no_sharing))]
    vote_tally::sharing();
    #[cfg(not(no_filler))]
    vote_tally::filler();
}
