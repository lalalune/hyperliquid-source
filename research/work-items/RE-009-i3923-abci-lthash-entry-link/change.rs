unsafe extern "Rust" {
    fn ext_store_account(t: &mut Table, pair: (Address, &Account));
}

#[inline(never)]
unsafe fn store_account(t: &mut Table, pair: (Address, &Account)) {
    ext_store_account(t, pair)
}

#[no_mangle]
pub unsafe fn change(t: &mut Table, k: &Address, v: &Account) {
    match account_read(&t.db, *k) {
        Err(e) => drop(e),
        Ok(None) => {}
        Ok(Some(ref old)) => {
            let a = *old;
            if a[8] == v[8] && a[..4] == v[..4] && a[4..8] == v[4..8] {
                return;
            }
            t.mix::<false>(account_entry(k, old));
        }
    }
    let next = account_entry(k, v);
    t.mix::<true>(next);
    store_account(t, (*k, v));
}
