// RE-008 node 115: element formulations for the second VecDeque<96-byte row> encoder shape.
// Appended after the writer-depth harness source (write.rs + writers.rs + queues.rs). MIT.
macro_rules! variant {
    ($t:ident, $fc:ident, $fb:ident, |$s:ident, $e:ident| $body:block) => {
        pub struct $t(pub Signed);
        impl Encode for $t {
            #[inline(always)]
            fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> { self.0.encode(e) }
        }
        impl Encode for VecDeque<$t> {
            #[inline(never)]
            fn encode<E: Encoder>(&self, $e: &mut E) -> Result<(), EncodeError> { let $s = self; $body }
        }
        pub fn $fc(d: &VecDeque<$t>, e: &mut EncSize) -> Result<(), EncodeError> { d.encode(e) }
        pub fn $fb(d: &VecDeque<$t>, e: &mut EncVec) -> Result<(), EncodeError> { d.encode(e) }
    };
}
variant!(LoopWhileLet, lw_count, lw_buffer, |s, e| { let n = s.len(); e.writer().write_u64(n as u64)?; let mut it = s.iter(); while let Some(p) = it.next() { p.encode(e)?; } Ok(()) });
variant!(LoopTryFold, lf_count, lf_buffer, |s, e| { e.writer().write_u64(s.len() as u64)?; s.iter().try_for_each(|p| p.encode(e)) });

pub struct G<T>(pub VecDeque<T>);
impl<T: Encode> Encode for G<T> {
    #[inline(never)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> {
        e.writer().write_u64(self.0.len() as u64)?;
        for x in self.0.iter() { x.encode(e)?; }
        Ok(())
    }
}
pub struct Addr(pub [u8; 20]);
impl Encode for Addr {
    #[inline(always)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> { self.0.encode(e) }
}
pub struct SV { pub a: [u8; 20], pub s: Signature }
impl Encode for SV {
    #[inline(always)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> { self.a.encode(e)?; self.s.encode(e)?; Ok(()) }
}
pub struct SA { pub a: Addr, pub s: Signature }
impl Encode for SA {
    #[inline(always)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> { self.a.encode(e)?; self.s.encode(e)?; Ok(()) }
}
pub struct P<A, B> { pub a: A, pub s: B }
impl<A: Encode, B: Encode> Encode for P<A, B> {
    #[inline(always)]
    fn encode<E: Encoder>(&self, e: &mut E) -> Result<(), EncodeError> { self.a.encode(e)?; self.s.encode(e)?; Ok(()) }
}
const _: () = assert!(std::mem::offset_of!(SV, s) == 0);
const _: () = assert!(std::mem::offset_of!(SA, s) == 0x18);
const _: () = assert!(std::mem::offset_of!(P<[u8; 20], Signature>, s) == 0x18);
macro_rules! roots { ($($c:ident $b:ident $t:ty;)*) => { $(
pub fn $c(d: &G<$t>, e: &mut EncSize) -> Result<(), EncodeError> { d.encode(e) }
pub fn $b(d: &G<$t>, e: &mut EncVec) -> Result<(), EncodeError> { d.encode(e) }
)* } }
roots! { g_tuple_count g_tuple_buffer Signed; g_sv_count g_sv_buffer SV; g_sa_count g_sa_buffer SA; g_p_count g_p_buffer P<[u8; 20], Signature>; }
