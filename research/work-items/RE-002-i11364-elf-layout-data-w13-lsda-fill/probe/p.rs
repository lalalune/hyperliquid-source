pub struct D(pub u32);
impl Drop for D { fn drop(&mut self) { println!("{}", self.0) } }
#[inline(never)] pub fn f(x: u32) { let _a = D(x); g(x); let _b = D(x+1); g(x+1); }
#[inline(never)] pub fn g(x: u32) { if x == 7 { panic!("x") } }
#[inline(never)] pub fn h(x: u32) { let _a = D(x); g(x); }
