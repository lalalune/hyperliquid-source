//! Independently authored reconstruction of selected node #115 `l1` functions.
#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::hint::black_box;
pub mod dex;
pub mod qtys;
pub mod spot;
pub mod outcome;
pub mod notional;
pub mod xfer;
pub mod pdi;
pub mod perp;
pub mod dexh;
mod err;

// ---------------------------------------------------------------------------
// books.rs:19:47 -- cursor constructor over `Books::books[idx]` (Book = 0x120 B)
// ---------------------------------------------------------------------------
#[repr(C)]
pub struct Book(pub [u64; 0x120 / 8]);

#[repr(C)]
pub struct BooksA {
    pub pad: [u8; 0x3ad8],
    pub books: Vec<Book>,
}

pub struct Pending(pub String);

#[repr(C)]
pub struct BookCursor<'a, B> {
    pub pending: Vec<Pending>,
    pub book: &'a Book,
    pub books: &'a B,
}

#[inline(never)]
pub fn books_cursor_t22e7590(idx: usize, books: &BooksA) -> BookCursor<'_, BooksA> {
    BookCursor { pending: Vec::new(), book: books.books.get(idx).unwrap(), books }
}

#[inline(never)]
pub fn books_cursor_t22e7590_a(idx: usize, books: &BooksA) -> BookCursor<'_, BooksA> {
    let pending = Vec::new();
    let book = books.books.get(idx).unwrap();
    BookCursor { pending, book, books }
}

#[inline(never)]
pub fn books_cursor_t22e7590_b(idx: usize, books: &BooksA) -> BookCursor<'_, BooksA> {
    BookCursor { pending: vec![], book: &books.books[idx], books }
}

#[inline(never)]
pub fn books_cursor_t22e7590_c(idx: usize, books: &BooksA) -> BookCursor<'_, BooksA> {
    BookCursor { pending: Default::default(), book: books.books.get(idx).expect(""), books }
}

pub struct Big(pub String, pub [u64; (0x2c8 - 24) / 8]);
pub struct CursorD<'a, B> {
    pub book: &'a Book,
    pub books: &'a B,
    pub pending: Vec<Big>,
}

#[inline(never)]
pub fn books_cursor_t22e7590_d(idx: usize, books: &BooksA) -> CursorD<'_, BooksA> {
    CursorD { pending: Vec::new(), book: books.books.get(idx).unwrap(), books }
}

impl<'a, B> CursorD<'a, B> {
    #[inline]
    fn new(book: &'a Book, books: &'a B) -> Self {
        CursorD { book, books, pending: Vec::new() }
    }
}

#[inline(never)]
pub fn books_cursor_t22e7590_e(idx: usize, books: &BooksA) -> CursorD<'_, BooksA> {
    let mut v: Vec<Big> = Vec::new();
    let c = CursorD::new(books.books.get(idx).unwrap(), books);
    black_box(&mut v);
    c
}

#[inline(never)]
pub fn books_cursor_t22e7590_f(idx: usize, books: &BooksA) -> CursorD<'_, BooksA> {
    let mut c = CursorD { pending: Vec::new(), book: &books.books[0..0].first().unwrap_or(&books.books[0]), books };
    c.book = books.books.get(idx).unwrap();
    c
}

pub struct Unw(pub [u64; 0x2c8 / 8]);
impl Drop for Unw {
    #[inline(never)]
    fn drop(&mut self) {
        hl_w20_fpl1_ext::opaque_drop(&mut self.0);
    }
}

pub trait HasBooks {
    fn books(&self) -> &Vec<Book>;
}
impl HasBooks for BooksA {
    #[inline(always)]
    fn books(&self) -> &Vec<Book> {
        &self.books
    }
}

pub struct CursorG<'a, T, B> {
    pub pending: Vec<T>,
    pub book: &'a Book,
    pub books: &'a B,
}

impl<'a, T, B: HasBooks> CursorG<'a, T, B> {
    #[inline(never)]
    pub fn new_t22e7590_g(idx: usize, books: &'a B) -> Self {
        CursorG { pending: Vec::new(), book: books.books().get(idx).unwrap(), books }
    }
}

#[inline(never)]
pub fn books_cursor_t22e7590_h(idx: usize, books: &BooksA) -> CursorG<'_, Unw, BooksA> {
    CursorG { pending: Vec::new(), book: books.books.get(idx).unwrap(), books }
}

#[inline(never)]
pub fn books_cursor_t22e7590_i(idx: usize, books: &BooksA) -> CursorG<'_, Unw, BooksA> {
    let scratch: Vec<Unw> = Vec::new();
    let book = books.books.get(idx).unwrap();
    let c = CursorG { pending: Vec::new(), book, books };
    drop(scratch);
    c
}

impl<'a, T, B: HasBooks> CursorG<'a, T, B> {
    #[inline(never)]
    pub fn new2_t22e7590_j(idx: usize, books: &'a B) -> Self {
        let mut c = CursorG { pending: Vec::new(), book: &books.books()[0], books };
        c.book = books.books().get(idx).unwrap();
        c
    }
}

#[repr(C)]
pub struct BooksB {
    pub pad: [u8; 0x4648],
    pub books: Vec<Book>,
}

#[inline(never)]
pub fn books_cursor_t5af0640(idx: usize, books: &BooksB) -> CursorG<'_, Unw, BooksB> {
    let scratch: Vec<Unw> = Vec::new();
    let book = books.books.get(idx).unwrap();
    let c = CursorG { pending: Vec::new(), book, books };
    drop(scratch);
    c
}

// ---------------------------------------------------------------------------
// spot_meta.rs: TokenInfo (0x158 B) accessors
// ---------------------------------------------------------------------------
#[repr(C)]
pub struct TokenInfo {
    pub pad0: [u8; 0x30],
    pub name: String,
    pub sz_decimals: u8,
    pub wei_decimals: u8,
    pub pad1: [u8; 6],
    pub spots: Vec<usize>,
    pub pad2: [u8; 0x158 - 0x68],
}

#[repr(C)]
pub struct SpotMeta {
    pub spot_infos: Vec<[u64; 4]>,
    pub token_infos: Vec<TokenInfo>,
}

impl SpotMeta {
    #[inline(always)]
    fn token_info(&self, token: usize) -> &TokenInfo {
        self.token_infos.get(token).unwrap()
    }
}

#[inline(never)]
pub fn spot_token_name_t3c49700(meta: &SpotMeta, token: usize) -> String {
    if token == 0 {
        return "USDC".to_string();
    }
    meta.token_info(token).name.clone()
}

#[inline(never)]
pub fn spot_wei_to_sz_t434f580(wei: u64, token: usize, meta: &SpotMeta) -> u64 {
    let info = meta.token_info(token);
    let factor = info
        .wei_decimals
        .checked_sub(info.sz_decimals)
        .and_then(|d| 10u64.checked_pow(d as u32))
        .unwrap();
    wei / factor
}

#[inline(never)]
pub fn spot_token_name_t3c49700_b(meta: &SpotMeta, token: usize) -> String {
    if token != 0 {
        meta.token_info(token).name.clone()
    } else {
        "USDC".to_string()
    }
}

#[inline(never)]
pub fn spot_token_name_t3c49700_c(meta: &SpotMeta, token: usize) -> String {
    match token {
        0 => "USDC".to_owned(),
        _ => meta.token_info(token).name.clone(),
    }
}

impl TokenInfo {
    #[inline(always)]
    fn wei_factor(&self) -> Option<u64> {
        let d = self.wei_decimals.checked_sub(self.sz_decimals)?;
        10u64.checked_pow(d as u32)
    }
}

#[inline(never)]
pub fn spot_wei_to_sz_t434f580_b(wei: u64, token: usize, meta: &SpotMeta) -> u64 {
    wei / meta.token_info(token).wei_factor().unwrap()
}

#[inline(never)]
pub fn spot_wei_to_sz_t434f580_c(wei: u64, token: usize, meta: &SpotMeta) -> u64 {
    let info = meta.token_info(token);
    let f = match info.wei_decimals.checked_sub(info.sz_decimals) {
        Some(d) => 10u64.checked_pow(u32::from(d)),
        None => None,
    };
    wei / f.unwrap()
}

#[inline(never)]
pub fn spot_wei_to_sz_t434f580_d(wei: u64, token: usize, meta: &SpotMeta) -> u64 {
    let info = meta.token_info(token);
    let f = info.wei_decimals.checked_sub(info.sz_decimals).map(|d| 10u64.checked_pow(d as u32)).flatten();
    wei.checked_div(f.unwrap()).unwrap_or(0)
}

#[inline(never)]
pub fn spot_wei_to_sz_t434f580_e(wei: u64, token: usize, meta: &SpotMeta) -> u64 {
    let info = meta.token_info(token);
    let f = (info.wei_decimals as u32).checked_sub(info.sz_decimals as u32).and_then(|d| 10u64.checked_pow(d));
    wei / f.unwrap()
}

#[inline(never)]
pub fn spot_token_name_t3c49700_d(meta: &SpotMeta, token: usize) -> String {
    let name: &str = if token == 0 { "USDC" } else { &meta.token_info(token).name };
    name.to_string()
}

#[inline(never)]
pub fn anchor_all() {
    dex::anchor();
    dex::anchor2();
    dex::anchor3();
    dexh::anchor_helpers();
    spot::anchor();
    spot::anchor_c();
    outcome::anchor();
    notional::anchor();
    xfer::anchor();
    pdi::anchor();
    perp::anchor();
    black_box(spot_token_name_t3c49700_d as fn(&SpotMeta, usize) -> String);
    black_box(spot_token_name_t3c49700_b as fn(&SpotMeta, usize) -> String);
    black_box(spot_token_name_t3c49700_c as fn(&SpotMeta, usize) -> String);
    black_box(spot_wei_to_sz_t434f580_b as fn(u64, usize, &SpotMeta) -> u64);
    black_box(spot_wei_to_sz_t434f580_c as fn(u64, usize, &SpotMeta) -> u64);
    black_box(spot_wei_to_sz_t434f580_d as fn(u64, usize, &SpotMeta) -> u64);
    black_box(spot_wei_to_sz_t434f580_e as fn(u64, usize, &SpotMeta) -> u64);
    black_box(books_cursor_t5af0640 as fn(usize, &BooksB) -> CursorG<'_, Unw, BooksB>);
    black_box(spot_token_name_t3c49700 as fn(&SpotMeta, usize) -> String);
    black_box(spot_wei_to_sz_t434f580 as fn(u64, usize, &SpotMeta) -> u64);
    black_box(books_cursor_t22e7590_i as fn(usize, &BooksA) -> CursorG<'_, Unw, BooksA>);
    black_box(CursorG::<Unw, BooksA>::new_t22e7590_g as fn(usize, &'static BooksA) -> CursorG<'static, Unw, BooksA>);
    black_box(books_cursor_t22e7590_h as fn(usize, &BooksA) -> CursorG<'_, Unw, BooksA>);
    black_box(books_cursor_t22e7590_d as fn(usize, &BooksA) -> CursorD<'_, BooksA>);
    black_box(books_cursor_t22e7590_e as fn(usize, &BooksA) -> CursorD<'_, BooksA>);
    black_box(books_cursor_t22e7590_a as fn(usize, &BooksA) -> BookCursor<'_, BooksA>);
    black_box(books_cursor_t22e7590_b as fn(usize, &BooksA) -> BookCursor<'_, BooksA>);
    black_box(books_cursor_t22e7590_c as fn(usize, &BooksA) -> BookCursor<'_, BooksA>);
    black_box(books_cursor_t22e7590 as fn(usize, &BooksA) -> BookCursor<'_, BooksA>);
}
