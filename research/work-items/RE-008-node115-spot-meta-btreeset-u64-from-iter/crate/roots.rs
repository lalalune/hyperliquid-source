use std::collections::BTreeSet;
pub struct It { pub a: [u64; 10], pub n: u64 }
impl Iterator for It {
    type Item = u64;
    #[inline(never)]
    fn next(&mut self) -> Option<u64> {
        if self.n == 0 { return None; }
        self.n -= 1;
        let i = (self.n % 10) as usize;
        self.a[i] = self.a[i].wrapping_mul(6364136223846793005).wrapping_add(self.n);
        Some(self.a[i])
    }
}
#[inline(never)]
pub fn roots() -> [*const (); 3] {
    [<BTreeSet<u64> as FromIterator<u64>>::from_iter::<It> as *const (),
     <BTreeSet<u64> as FromIterator<u64>>::from_iter::<It2> as *const (),
     <BTreeSet<u64> as FromIterator<u64>>::from_iter::<It3> as *const ()]
}
pub struct It2 { pub a: [u64; 10], pub n: u64 }
impl Iterator for It2 {
    type Item = u64;
    #[inline(never)]
    fn next(&mut self) -> Option<u64> {
        if self.n == 0 { return None; }
        self.n -= 1;
        let i = (self.n % 10) as usize;
        self.a[i] = self.a[i].rotate_left(7) ^ self.n;
        Some(self.a[i])
    }
}
pub struct It3 { pub a: [u64; 11], pub n: u64 }
impl Iterator for It3 {
    type Item = u64;
    #[inline(never)]
    fn next(&mut self) -> Option<u64> {
        if self.n == 0 { return None; }
        self.n -= 1;
        let i = (self.n % 11) as usize;
        self.a[i] = self.a[i].wrapping_add(self.n) ^ 0x9e37;
        Some(self.a[i])
    }
}
