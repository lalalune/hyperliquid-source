// Independently authored MIT compiler probe; nested payload is an explicit model.
#[repr(C)]
#[derive(Debug, PartialEq, Eq)]
pub struct Payload(pub Vec<u8>);
impl Clone for Payload {
    #[inline(never)]
    fn clone(&self) -> Self {
        #[cfg(test)]
        HOOK.with(|h| {
            let mut h = h.borrow_mut();
            if h.1 == h.0 { panic!("injected payload clone failure"); }
            h.1 += 1;
        });
        Self(self.0.clone())
    }
}
#[repr(C)]
#[derive(Debug, PartialEq, Eq)]
pub struct Receipt {
    pub payload: Payload,
    pub cumulative: u64,
    pub field32: u8,
    pub field33: u8,
}
impl Clone for Receipt {
    fn clone(&self) -> Self {
        let field33 = self.field33;
        let field32 = self.field32;
        let cumulative = self.cumulative;
        let payload = self.payload.clone();
        Self { payload, cumulative, field32, field33 }
    }
}
#[no_mangle]
#[inline(never)]
pub fn receipt_clone(rows: std::slice::Iter<'_, Receipt>) -> Vec<Receipt> {
    rows.cloned().collect()
}

#[cfg(test)]
thread_local! {
    static HOOK: std::cell::RefCell<(usize, usize, usize)> = const { std::cell::RefCell::new((usize::MAX, 0, 0)) };
}
#[cfg(test)]
impl Drop for Payload {
    fn drop(&mut self) { HOOK.with(|h| h.borrow_mut().2 += 1); }
}
#[cfg(test)]
#[path = "checks.rs"]
mod checks;
