#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use bincode_fork::{
    abci::{GreetingHash, NormalizedGreetingHash},
    de::BlockSignature,
    Decode, DecodeError, DecoderImpl, SliceReader,
};
type Input<'a> = DecoderImpl<SliceReader<'a>>;
fn main() {
    std::hint::black_box(
        NormalizedGreetingHash::decode::<SliceReader<'static>>
            as fn(&mut Input<'static>) -> Result<NormalizedGreetingHash, DecodeError>,
    );
    std::hint::black_box(
        GreetingHash::decode::<SliceReader<'static>>
            as fn(&mut Input<'static>) -> Result<GreetingHash, DecodeError>,
    );
    std::hint::black_box(
        BlockSignature::decode::<SliceReader<'static>>
            as fn(&mut Input<'static>) -> Result<BlockSignature, DecodeError>,
    );
}
