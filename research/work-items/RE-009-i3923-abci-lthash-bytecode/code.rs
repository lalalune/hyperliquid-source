use layout::Code;
type Hash = [u8; 32];
unsafe extern "Rust" {
    fn ext_code_read(db: &[u64; 27], key: Hash) -> Read<Code>;
    fn ext_code_entry(key: &Hash, v: *const Code) -> Vec<u8>;
    fn ext_code_store(t: &mut Table, pair: (Hash, &Code));
}
#[inline(never)]
unsafe fn code_read(db: &[u64; 27], key: Hash) -> Read<Code> {
    ext_code_read(db, key)
}
#[inline(never)]
unsafe fn code_entry(k: &Hash, v: *const Code) -> Vec<u8> {
    ext_code_entry(k, v)
}
#[inline(never)]
unsafe fn code_store(t: &mut Table, pair: (Hash, &Code)) {
    ext_code_store(t, pair)
}
#[no_mangle]
pub unsafe fn change(t: &mut Table, k: &Hash, v: &Code) {
    match code_read(&t.db, *k) {
        Err(e) => drop(e),
        Ok(None) => {}
        Ok(Some(old)) => {
            if old.original() == v.original() {
                return;
            }
            t.mix::<false>(code_entry(k, &old));
        }
    }
    let next = code_entry(k, v);
    t.mix::<true>(next);
    code_store(t, (*k, v));
}
