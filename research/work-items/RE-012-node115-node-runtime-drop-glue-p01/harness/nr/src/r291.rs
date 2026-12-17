use crate::*;
pub struct Pair2 { a: Box<str>, b: Box<str> }
pub struct Clo { h: Option<Box<str>>, a: Arc<P0> }
pub type Ok2 = Result<Vec<Pair2>, E68<106>>;
#[repr(C)]
pub struct Vt { x: [usize; 3], drop: fn(*const ()) }
#[repr(C)]
pub struct Wk { vt: Option<&'static Vt>, d: *const () }
impl Drop for Wk { #[inline(always)] fn drop(&mut self) { if let Some(v) = self.vt { (v.drop)(self.d) } } }
#[repr(C)]
pub struct Trailer { p: [u64; 2], w: Wk, h: Option<Arc<P1>> }
#[repr(C)]
pub struct Core { o: Option<Arc<P1>>, y: [u64; 2], st: Stage<Option<Clo>, Ok2> }
#[repr(C)]
pub struct Cell { x: [u64; 4], c: Core, z: [u64; 2], t: Trailer }
pins!(Result<Ok2, Je>, E68<106>, Stage<Option<Clo>, Ok2>, Cell, Trailer);
