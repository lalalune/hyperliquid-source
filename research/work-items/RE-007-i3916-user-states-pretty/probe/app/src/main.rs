#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let v = std::hint::black_box(book::OpenOrderTracker { user_to_data: book::SeqMap(Default::default()) });
    println!("{}", book::write(&v));
    let c = std::hint::black_box(book::Clearinghouse { user_states: book::UserStates {
        user_to_state: book::SeqMap(Default::default()), users_with_positions: Default::default(),
        check_all_users_for_liquidatables: false, asset_to_oi_szi: book::L1Map::Small(Default::default()),
        open_order_tracker: v, ar: Default::default() }, n: 0 });
    println!("{}", book::write_ch(&c));
}
