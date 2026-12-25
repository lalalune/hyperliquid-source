use size_model::*;
use std::collections::VecDeque;
use std::hint::black_box;

#[repr(C)]
pub struct Signature {
    r: Limbs<u64>,
    s: Limbs<u64>,
    v: u8,
}

impl Encode for Signature {
    fn encode<E: Encoder>(&self, e: &mut E) -> Res {
        Fields {
            v: &self.v,
            s: self.s,
            r: self.r,
        }
        .encode(e)
    }
}

type Address = [u8; 20];
type Queue = VecDeque<(Address, Signature)>;

const _: () = assert!(size_of::<(Address, Signature)>() == 96);

mod queues {
    use super::*;
    #[no_mangle]
    #[inline(never)]
    pub fn measure_second(x: &Queue, e: &mut Sizer) -> Res {
        length_ordered(e, x.len())?;
        for item in x.iter().take_while(|_| true) {
            item.encode(e)?;
        }
        Ok(())
    }

    #[no_mangle]
    #[inline(never)]
    pub fn measure_first(x: &Queue, e: &mut Sizer) -> Res {
        length_ordered(e, x.len())?;
        for item in x.iter().peekable() {
            item.encode(e)?;
        }
        Ok(())
    }
}

fn main() {
    black_box((
        Limbs::<u64>::encode::<Sizer> as *const (),
        varint_u64_ordered::<SizeWriter> as *const (),
    ));
    black_box((
        queues::measure_first as *const (),
        queues::measure_second as *const (),
    ));
}
