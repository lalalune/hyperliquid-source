//! Node #115 encoder of a borrowed GossipRpcRequest into a vector: 0x2e37360.
//! Variant names and order come from RE-005-node115-transport-runtime-logic-byte-matches; `Round` is a placeholder.
use size_model::*;
use std::hint::black_box;

/// Rebuilds the result of the integer encoder.
pub struct Round(pub u64);
impl Encode for Round {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        self.0.encode(e)?;
        Ok(())
    }
}
macro_rules! request {
    ($(#[$doc:meta])* $name:ident, $entry:ident, $round:ty, $one:ident, $two:ident) => {
        $(#[$doc])*
        pub enum $name {
            ClientBlocks { start_round: $round, end_round: $round },
            Peers,
            GossipStatus,
        }
        impl Encode for $name {
            fn encode<E: Encoder>(&self, e: &mut E) -> Res {
                match self {
                    $name::ClientBlocks { $one, $two } => {
                        0u32.encode(e)?;
                        $one.encode(e)?;
                        $two.encode(e)?;
                        Ok(())
                    }
                    $name::Peers => 1u32.encode(e),
                    $name::GossipStatus => 2u32.encode(e),
                }
            }
        }
        #[no_mangle]
        #[inline(never)]
        pub fn $entry(x: &&$name, e: &mut Buffer) -> Res {
            (**x).encode(e)
        }
    };
}
request!(GossipRpcRequest, request, Round, start_round, end_round);
request!(/** Negative control: the integer result is forwarded. */ Forwarded, neg_forwarded, u64, start_round, end_round);
request!(/** Negative control: the last round is written first. */ Swapped, neg_swapped, Round, end_round, start_round);

/// Vectors of other element types, as in any larger program. They keep the size and alignment arguments of the growth function.
#[cfg(not(no_other_vectors))]
#[inline(never)]
fn grow<T>(v: &mut Vec<T>, n: usize) {
    v.reserve(n)
}

fn main() {
    for entry in [request as *const (), neg_forwarded as *const (), neg_swapped as *const ()] {
        black_box(entry);
    }
    black_box(varint_u64::<VecWriter> as *const ());
    #[cfg(not(no_other_vectors))]
    {
        black_box(grow::<u64> as *const ());
        black_box(grow::<[u8; 3]> as *const ());
    }
}
