use node115_alt_trading_action_serialize::vote_global::VoteGlobalAction;
use rmp_serde::config::{DefaultConfig, StructMapConfig};
use serde::Serialize;
use std::{fs::File, hint::black_box, io::BufWriter};

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
    type Config = StructMapConfig<DefaultConfig>;
    type Buffer = rmp_serde::Serializer<&'static mut BufWriter<File>, Config>;
    type Vector = rmp_serde::Serializer<Vec<u8>, Config>;
    black_box(
        VoteGlobalAction::serialize::<&'static mut Buffer>
            as fn(&VoteGlobalAction, &'static mut Buffer) -> Result<(), _>,
    );
    black_box(
        VoteGlobalAction::serialize::<&'static mut Vector>
            as fn(&VoteGlobalAction, &'static mut Vector) -> Result<(), _>,
    );
}
