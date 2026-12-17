#[inline(never)]
pub fn tick(book: &Book, asset: usize, px: u64) -> u64 {
    let a = &book.assets[asset];
    if book.fixed.get(&(a.quote as u64)).is_some() {
        return 1000;
    }
    let t: u64 =
    {
        let mut t = 1u64;
        if px >= 100000 {
            t = 10;
            if px >= 1000000 {
                t = 100;
                if px >= 10000000 {
                    t = 1000;
                    if px >= 100000000 {
                        t = 10000;
                        if px >= 1000000000 {
                            t = 100000;
                            if px >= 10000000000 {
                                t = 1000000;
                                if px >= 100000000000 {
                                    t = 10000000;
                                    if px >= 1000000000000 {
                                        t = 100000000;
                                        if px >= 10000000000000 {
                                            t = 1000000000;
                                            if px >= 100000000000000 {
                                                t = 10000000000;
                                                if px >= 1000000000000000 {
                                                    t = 100000000000;
                                                    if px >= 10000000000000000 {
                                                        t = 1000000000000;
                                                        if px >= 100000000000000000 {
                                                            t = 10000000000000;
                                                            if px >= 1000000000000000000 {
                                                                t = 100000000000000;
                                                                t = if px < 10000000000000000000 { 100000000000000 } else { 1000000000000000 };
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        t
    };
    let e = decimals_diff(book, a);
    match 10u64.checked_pow(e as u32) { Some(m) => t.min(m), None => t }
}

#[inline(always)]
fn token(book: &Book, i: usize) -> &Token {
    book.tokens.get(i).unwrap()
}

#[inline(always)]
fn decimals_diff(book: &Book, a: &Asset) -> u8 {
    token(book, a.base).base_decimals - token(book, a.quote).quote_decimals
}
