use size_model::*;
use std::collections::{BTreeMap, VecDeque};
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
type Tree = BTreeMap<Address, Signature>;

#[repr(C)]
pub struct Record {
    first: Rows<Queue, Tree>,
    second: Rows<Queue, Tree>,
    prefix: [u8; 32],
}

const _: () = {
    assert!(size_of::<(Address, Signature)>() == 96);
    assert!(std::mem::offset_of!(Record, second) == 32);
    assert!(std::mem::offset_of!(Record, prefix) == 64);
};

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

// Opaque edges outside the size loop.
macro_rules! boundary {
    ($name:ident,$data:ty,$enc:ty,$n:expr) => {
        #[inline(never)]
        #[no_mangle]
        pub fn $name(x: &$data, e: &mut $enc) -> Res {
            black_box(x);
            black_box(e as *mut _);
            varint_u64(e.writer(), black_box($n))
        }
    };
}
boundary!(size_tree_a, Tree, Sizer, 1);
boundary!(size_tree_b, Tree, Sizer, 2);
boundary!(write_tree, Tree, Buffer, 1);
boundary!(write_a, Queue, Buffer, 2);
boundary!(write_b, Queue, Buffer, 3);

macro_rules! pair {
    ($name:ident,$enc:ty,$qa:path,$ta:path,$qb:path,$tb:path) => {
        #[no_mangle]
        #[inline(never)]
        pub fn $name(x: &Record, e: &mut $enc) -> Res {
            x.prefix.encode(e)?;
            match &x.first {
                Rows::Queue(q) => $qa(q, e),
                Rows::Tree(t) => $ta(t, e),
            }?;
            match &x.second {
                Rows::Tree(t) => $tb(t, e),
                Rows::Queue(q) => $qb(q, e),
            }?;
            Ok(())
        }
    };
}
pair!(
    composite,
    Sizer,
    queues::measure_first,
    size_tree_a,
    queues::measure_second,
    size_tree_b
);
pair!(
    write_record,
    Buffer,
    write_a,
    write_tree,
    write_b,
    write_tree
);

fn main() {
    black_box((
        Limbs::<u64>::encode::<Sizer> as *const (),
        varint_u64_ordered::<SizeWriter> as *const (),
    ));
    black_box((composite as *const (), write_record as *const ()));
}
