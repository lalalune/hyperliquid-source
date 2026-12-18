use model::vote_global::VoteGlobalAction;
use rmp_serde::Serializer;
use serde::Serialize;
fn main() {
    std::hint::black_box(
        <VoteGlobalAction as Serialize>::serialize::<
            &mut Serializer<
                std::io::BufWriter<std::fs::File>,
                rmp_serde::config::StructMapConfig<rmp_serde::config::DefaultConfig>,
            >,
        > as *const (),
    );
    std::hint::black_box(
        <VoteGlobalAction as Serialize>::serialize::<
            &mut Serializer<
                Vec<u8>,
                rmp_serde::config::StructMapConfig<rmp_serde::config::DefaultConfig>,
            >,
        > as *const (),
    );
}
