//! Request wrappers that first build a checked value and then submit it.
//! `--cfg recording` selects the recording router's state layout.
#![allow(dead_code, improper_ctypes)]
mod inner;
mod types;
use inner::*;
use std::hint::black_box;
use types::*;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Gives the text back. A refused text leaves its words in the error's unused bytes.
#[inline]
fn within<T: AsRef<str>>(text: T) -> Result<T, Error> {
    if text.as_ref().len() <= 100 { Ok(text) } else { Err(Error::Long) }
}

#[inline(always)]
fn book(s: &State, at: usize) -> Result<usize, Error> {
    // The error is built before the look-up and dropped when the book exists.
    s.books.get(at).ok_or(Error::Book).map(|_| at)
}
#[inline(always)]
fn order(
    s: &State, a: Option<usize>, b: Option<usize>, index: usize, amount: u64, user: User, flag: Option<User>,
) -> Result<Order, Error> {
    if index >= s.registry.count {
        return Err(Error::Index);
    }
    if amount >= u64::MAX / 20 {
        return Err(Error::Amount(amount));
    }
    let a = match a { Some(at) => Some(book(s, at)?), None => None };
    let b = match b { Some(at) => Some(book(s, at)?), None => None };
    Ok(Order { flag, user, sides: Sides { a, b, index, amount }, extra: Extra::None })
}
pub fn number_request(s: &mut State, u: &User, v: &NumberRequest) -> Check {
    let order = order(s, v.a, v.b, v.index, v.amount, v.user, v.flag)?;
    submit(s, u, order, None)
}

#[inline(always)]
fn plain(s: &mut State, texts: &Texts) -> Result<Order, Error> {
    let mut extra = None;
    parse(s, texts, &mut extra)
}
#[inline(always)]
fn submit_texts(s: &mut State, u: &User, v: &TextRequest) -> Check {
    let texts = Texts(v.texts.each_ref());
    let order = plain(s, &texts)?;
    submit(s, u, order, Some(v.number))
}
pub fn text_request(v: &TextRequest, u: &User, s: &mut State) -> Reply {
    submit_texts(s, u, v)?;
    Ok(Resp::Done)
}

#[inline]
fn id(s: &State, index: usize, name: &String) -> Result<u64, Error> {
    let name = within(name)?;
    unsafe { resolve(&s.registry, index, name) }
}
#[inline]
fn renaming(s: &State, name: &Option<String>, index: usize, kind: Kind) -> Result<Rename, Error> {
    if index >= s.registry.count {
        return Err(Error::Index);
    }
    let id = name.as_ref().map(|name| id(s, index, name)).transpose()?;
    Ok(Rename { id, index, kind })
}
pub fn name_request(s: &mut State, u: &User, v: &NameRequest) -> Check {
    let v = renaming(s, &v.name, v.index, v.kind)?;
    rename(s, u, v)
}

fn main() {
    black_box((number_request as *const (), text_request as *const (), name_request as *const ()));
}
