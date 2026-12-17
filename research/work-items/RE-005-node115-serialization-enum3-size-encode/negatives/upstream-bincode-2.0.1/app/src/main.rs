#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub mod m {
    use bincode::enc::{Encode, Encoder};
    use bincode::error::EncodeError;

    #[derive(bincode::Encode)]
    pub enum E {
        A(u64, u64),
        B,
        C,
    }

    pub struct R9<'a>(pub &'a E);
    impl<'a> Encode for R9<'a> {
        #[inline(never)]
        fn encode<En: Encoder>(&self, e: &mut En) -> Result<(), EncodeError> {
            self.0.encode(e)
        }
    }
}

use bincode::enc::{Encode, EncoderImpl, write::SizeWriter};

#[inline(never)]
pub fn size_of(r: &m::R9<'_>) -> usize {
    let mut e = EncoderImpl::new(SizeWriter::default(), bincode::config::standard());
    let _ = r.encode(&mut e);
    e.into_writer().bytes_written
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let v = match args.len() { 0 => m::E::B, 1 => m::E::A(args.len() as u64, 7), _ => m::E::C };
    let n = size_of(&m::R9(&v));
    std::process::exit(n as i32);
}
