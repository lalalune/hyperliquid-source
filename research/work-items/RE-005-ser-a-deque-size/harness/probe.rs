use size_model::*;
use std::collections::VecDeque;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub mod deque_sig {
    use super::*;
    #[repr(C)]
    #[derive(PartialEq, Eq, PartialOrd, Ord)]
    pub struct InlineAddr(pub [u8; 20]);
    impl Encode for InlineAddr {
        #[inline]
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            self.0.encode(e)?;
            Ok(())
        }
    }
    #[repr(C)]
    pub struct LimbSig {
        pub r: Limbs<u64>,
        pub s: Limbs<u64>,
        pub v: u8,
    }
    impl Encode for LimbSig {
        fn encode<E: Encoder>(&self, e: &mut E) -> Res {
            Fields {
                v: &self.v,
                s: self.s,
                r: self.r,
            }
            .encode(e)
        }
    }
}

use deque_sig::*;

#[no_mangle]
#[inline(never)]
pub fn count_rows(x: &VecDeque<(InlineAddr, LimbSig)>, e: &mut Sizer) -> Res {
    length_ordered(e, x.len())?;
    let mut rows = x.iter().take_while(|_| true);
    for item in rows.by_ref() {
        item.encode(e)?;
    }
    Ok(())
}

// A second, semantically equivalent loop for the code generation control.
#[no_mangle]
#[inline(never)]
pub fn next_row(x: &VecDeque<(InlineAddr, LimbSig)>, e: &mut Sizer) -> Res {
    length_ordered(e, x.len())?;
    let mut rows = x.iter().take_while(|_| true).peekable();
    while let Some(item) = rows.next_if(|_| true) {
        item.encode(e)?;
    }
    Ok(())
}

fn main() {
    black_box(count_rows as *const ());
    black_box(next_row as *const ());
    black_box(varint_u64_ordered::<SizeWriter> as *const ());
    black_box(Limbs::<u64>::encode::<Sizer> as *const ());
}
