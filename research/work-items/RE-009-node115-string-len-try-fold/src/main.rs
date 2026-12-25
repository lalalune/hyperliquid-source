//! Harness for <alloc::vec::into_iter::IntoIter<String> as Iterator>::try_fold as instantiated by
//! vec.into_iter().map(validate).collect::<Result<Vec<String>, Error>>() (node 115 0x3d3ae00, 331 bytes).
//!
//! Error is the shared 112-byte error model of RE-001-i3925-vaults-error-drop (src/tags.rs, u16 tag, Ok niche 418);
//! validate rejects strings longer than 10 bytes with the unit variant E344 (tag 0x158). validate lives in its own
//! module, so ThinLTO inlines it into try_fold only after the pre-link pipeline has run; that keeps the result in
//! memory across iterations and gives the payload stores of node 115. The users module gives drop_in_place::<Error>
//! callers in the vec::into_iter unit so that try_fold calls it instead of inlining it. MIT.
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
include!("tags.rs");

pub mod rules {
    use super::Error;
    pub fn validate(s: String) -> Result<String, Error> {
        if s.len() > 10 { Err(Error::E344) } else { Ok(s) }
    }
}

pub mod names {
    use super::Error;
    #[inline(never)]
    pub fn check(v: Vec<String>) -> Result<Vec<String>, Error> {
        v.into_iter().map(super::rules::validate).collect()
    }
}

pub mod users {
    use super::Error;
    #[inline(never)]
    pub fn d1(e: Error) -> usize { let r = matches!(e, Error::E2) as usize; drop(e); r }
    #[inline(never)]
    pub fn d2(v: Vec<Error>) -> usize { v.len() }
    #[inline(never)]
    pub fn d3(e: Option<Error>) -> bool { e.is_some() }
    #[inline(never)]
    pub fn d4(v: Vec<Error>) -> usize { let mut it = v.into_iter(); it.next().is_some() as usize }
}

fn main() {
    let n = std::env::args().count();
    let v: Vec<String> = (0..n).map(|i| i.to_string()).collect();
    let f: fn(Vec<String>) -> Result<Vec<String>, Error> = core::hint::black_box(names::check);
    let a = core::hint::black_box(users::d1)(Error::E3) + core::hint::black_box(users::d2)(vec![Error::E4])
        + core::hint::black_box(users::d3)(Some(Error::E5)) as usize
        + core::hint::black_box(users::d4)(vec![Error::E6, Error::E7]);
    println!("{}", a);
    println!("{}", f(v).map(|v| v.len()).unwrap_or(0));
}
