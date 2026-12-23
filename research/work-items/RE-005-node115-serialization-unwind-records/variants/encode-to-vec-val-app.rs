#![forbid(unsafe_code)]

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use bincode_fork::*;

pub struct Opaque1(pub [u64; 4]);
impl Encode for Opaque1 {
    #[inline(never)]
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        std::hint::black_box(self);
        if self.0[0] == 0xdeadbeef {
            panic!("encode fault");
        }
        for x in self.0 {
            encoder.writer().write(&x.to_le_bytes())?;
        }
        Ok(())
    }
}

pub struct Opaque2(pub [u64; 4]);
impl Encode for Opaque2 {
    #[inline(never)]
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        std::hint::black_box(self);
        if self.0[0] == 0xdeadbeef {
            panic!("encode fault");
        }
        for x in self.0 {
            encoder.writer().write(&x.to_le_bytes())?;
        }
        Ok(())
    }
}

pub struct Opaque3(pub [u64; 4]);
impl Encode for Opaque3 {
    #[inline(never)]
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        std::hint::black_box(self);
        if self.0[0] == 0xdeadbeef {
            panic!("encode fault 3");
        }
        for x in self.0 {
            encoder.writer().write(&x.to_le_bytes())?;
        }
        Ok(())
    }
}

fn main() {
    let f1: fn(&'static Opaque1, Configuration) -> Result<Vec<u8>, EncodeError> =
        encode_to_vec_ref::<Opaque1>;
    let f2: fn(&'static Opaque2, Configuration) -> Result<Vec<u8>, EncodeError> =
        encode_to_vec_val::<&'static Opaque2>;
    let f3: fn(&'static Opaque3, Configuration) -> Result<Vec<u8>, EncodeError> =
        encode_to_vec_val::<&'static Opaque3>;
    std::hint::black_box((f1 as *const (), f2 as *const (), f3 as *const ()));
}
