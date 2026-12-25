// RE-010. Compiled with the common IndexMap and State definitions from
// the node #115 sub-account spot processor. Only agent is compared.
mod types;
#[cfg(not(test))]
mod inner {
    //! Callees outside this comparison. They only keep the call boundary.
    use crate::types::*;
    use std::hint::black_box as b;

    #[inline(never)]
    pub fn parse(s: &mut State, texts: &Texts, extra: &mut Option<u64>) -> Result<Order, Error> {
        b((s, texts, extra));
        b(Err(Error::Last))
    }
    #[inline(never)]
    pub fn submit(s: &mut State, u: &User, order: Order, number: Option<u64>) -> Check {
        b((s, u, &order, number));
        b(Ok(()))
    }
}
#[cfg(test)]
#[path = "cases.rs"]
mod inner;
use inner::*;
use types::*;

mod admission {
    use super::*;
    pub fn resolve(s: &State, key: User) -> Option<User> {
        s.map.get(&key).copied()
    }
}
use admission::*;
#[inline(always)]
fn plain(s: &mut State, texts: &Texts) -> Result<Order, Error> {
    let mut extra = None;
    parse(s, texts, &mut extra)
}
#[no_mangle]
pub fn agent(s: &mut State, u: &User, v: &Action) -> Check {
    let texts = Texts(v.texts.each_ref());
    let order = plain(s, &texts)?;
    let source = order.flag.unwrap_or_else(|| *u);
    let first = resolve(s, source).unwrap_or(source);
    // The fallback address is a separate value from the index key.
    // #115 copies its last four bytes before the 16-byte prefix.
    #[cfg(not(whole_copy))]
    let second = {
        let (prefix, tail) = order.user.0.split_at(16);
        let mut fallback = User([0; 20]);
        let (first_bytes, last_bytes) = fallback.0.split_at_mut(16);
        last_bytes.copy_from_slice(tail);
        first_bytes.copy_from_slice(prefix);
        resolve(s, order.user).unwrap_or(fallback)
    };
    #[cfg(whole_copy)]
    let second = {
        let dest = order.user;
        resolve(s, dest).unwrap_or(dest)
    };
    if first != second {
        return Err(Error::Mismatch);
    }
    submit(s, u, order, Some(v.number))
}
#[cfg(not(test))]
fn main() {
    black_box((agent as *const (), other::touch_other as *const ()));
}
