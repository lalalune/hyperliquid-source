// RE-008 node 115: 32-byte address + calendar-time deque rows (0x5826990, 0x5828000). MIT.

impl Encode for VecDeque<([u8; 20], Civil)> {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> {
        let len = self.len();
        e.writer().write_u64(len as u64)?;
        for pair in self {
            pair.encode(e)?;
        }
        Ok(())
    }
}
pub fn civil_buffer(d: &VecDeque<([u8; 20], Civil)>, e: &mut EncVec) -> Result<(), EncodeError> { d.encode(e) }
pub fn civil_count(d: &VecDeque<([u8; 20], Civil)>, e: &mut EncSize) -> Result<(), EncodeError> { d.encode(e) }
const _: () = assert!(std::mem::size_of::<([u8; 20], Civil)>() == 32);
const _: () = assert!(std::mem::offset_of!(([u8; 20], Civil), 1) == 0x14);

pub struct G<T>(pub VecDeque<T>);
impl<T: Encode> Encode for G<T> {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> {
        e.writer().write_u64(self.0.len() as u64)?;
        for x in self.0.iter() { x.encode(e)?; }
        Ok(())
    }
}
pub struct CS { pub a: [u8; 20], pub t: Civil }
impl Encode for CS { #[inline(always)] fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> { self.a.encode(e)?; self.t.encode(e)?; Ok(()) } }
pub struct CT(pub ([u8; 20], Civil));
impl Encode for CT { #[inline(always)] fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> { self.0.encode(e) } }
macro_rules! roots { ($($c:ident $b:ident $t:ty;)*) => { $(
pub fn $c(d: &G<$t>, e: &mut EncSize) -> Result<(), EncodeError> { d.encode(e) }
pub fn $b(d: &G<$t>, e: &mut EncVec) -> Result<(), EncodeError> { d.encode(e) }
)* } }
roots! { gtc gtb ([u8; 20], Civil); gsc gsb CS; gnc gnb CT; }
const _: () = assert!(std::mem::offset_of!(CS, t) == 0x14);

pub struct Ndt { pub date: i32, pub secs: u32, pub frac: u32 }
impl Encode for Ndt {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> {
        let w = ((self.secs as u64) << 32) | (self.date as u32 as u64);
        Timestamp::from_packed_calendar(w, self.frac).encode(e)
    }
}
impl Encode for VecDeque<([u8; 20], Ndt)> {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> {
        let len = self.len();
        e.writer().write_u64(len as u64)?;
        for pair in self { pair.encode(e)?; }
        Ok(())
    }
}
pub fn ndt_buffer(d: &VecDeque<([u8; 20], Ndt)>, e: &mut EncVec) -> Result<(), EncodeError> { d.encode(e) }
pub fn ndt_count(d: &VecDeque<([u8; 20], Ndt)>, e: &mut EncSize) -> Result<(), EncodeError> { d.encode(e) }
