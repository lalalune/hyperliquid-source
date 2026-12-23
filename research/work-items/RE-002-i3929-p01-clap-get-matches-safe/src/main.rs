use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let app = clap::App::new("hl-node")
        .version("1.0")
        .arg(clap::Arg::with_name("chain").long("chain").takes_value(true))
        .subcommand(clap::SubCommand::with_name("run-non-validator"));
    let m = match app.get_matches_safe() { Ok(m) => m, Err(e) => { black_box(e.message); return; } };
    black_box(m.value_of("chain"));
    black_box(m.subcommand_name());
}
