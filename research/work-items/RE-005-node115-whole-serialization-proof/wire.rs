#![forbid(unsafe_code)]
use bincode_fork::*;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

struct Batch(Vec<[u64; 47]>);
#[repr(C)]
struct Header(u8, std::cell::Cell<bool>);

type Status = Result<(), EncodeError>;

// Opaque cross-CGU item and length boundaries.
#[inline(never)]
fn length<E: Encoder>(out: &mut E::W, n: usize) -> Status {
    let (out, n) = std::hint::black_box((out, n));
    if n < 251 {
        return out.write(&[n as u8]);
    }
    let (marker, width) = if n <= 65535 {
        (251, 2)
    } else if n <= u32::MAX as usize {
        (252, 4)
    } else {
        (253, 8)
    };
    out.write(&[marker])?;
    out.write(&n.to_le_bytes()[..width])
}
#[inline(never)]
fn item<E: Encoder>(x: &[u64; 47], out: &mut E) -> Status {
    std::hint::black_box((x, out));
    if std::hint::black_box(false) {
        panic!()
    }
    Ok(())
}
impl Encode for Batch {
    #[inline(always)]
    fn encode<E: Encoder>(&self, out: &mut E) -> Status {
        let slice = self.0.as_slice();
        length::<E>(out.writer(), slice.len())?;
        for x in slice {
            item(x, out)?;
        }
        Ok(())
    }
}
#[inline(never)]
fn word<E: Encoder>(x: &u32, out: &mut E) -> Status {
    let v = *std::hint::black_box(x);
    if v < 251 {
        out.writer().write(&[v as u8])
    } else if v <= 65535 {
        out.writer().write(&[251])?;
        out.writer().write(&(v as u16).to_le_bytes())
    } else {
        out.writer().write(&[252])?;
        out.writer().write(&v.to_le_bytes())
    }
}
impl Encode for Header {
    #[inline(always)]
    fn encode<E: Encoder>(&self, out: &mut E) -> Status {
        out.writer().write(&[self.0])?;
        if self.1.get() {
            word(&1, out)?;
        } else {
            word(&0, out)?;
        }
        out.writer().write(&[0])
    }
}

#[inline(never)]
fn reserve(v: &mut Vec<u64>, n: usize) {
    v.reserve(n)
}
fn main() {
    std::hint::black_box((
        encode_to_vec_ref::<Batch> as *const (),
        header as *const (),
        reserve as *const (),
    ));
}

#[inline(never)]
fn header(x: &Header, config: Configuration) -> Result<Vec<u8>, EncodeError> {
    let flag = x.1.get();
    let mut w = EncoderImpl {
        writer: VecWriter::with_capacity(3),
        config,
    };
    Header(x.0, flag.into()).encode(&mut w)?;
    Ok(w.writer.collect())
}
