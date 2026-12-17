#![forbid(unsafe_code)]
use support::*;
#[path = "l1/src/dex_registry/clearinghouses.rs"]
mod clearinghouses;
#[repr(C)]
pub struct State<const N: usize> {
    prefix: [u8; N],
    houses: Vec<House>,
    rest: [u8; 0x32e8],
    dexes: Vec<Dex>,
}
#[repr(C)]
struct Dex {
    books: Vec<Book>,
    gap: [u8; 0x1e8],
}
#[repr(C)]
struct Book {
    gap: [u64; 21],
    prices: [u64; 15],
}
#[inline(never)]
fn select<const N: usize>(asset: usize, state: &State<N>) -> &Book {
    let v = std::hint::black_box(state);
    &v.dexes[asset / 10000].books[asset % 10000]
}
#[inline(never)]
fn best(prices: &[u64; 15]) -> [u64; 2] {
    let p = std::hint::black_box(prices);
    [p[0], p[1]]
}
#[repr(C)]
pub struct Row {
    size: Option<u64>,
    pad: [u64; 2],
    price: u64,
    asset: usize,
    other: [u64; 3],
}
#[repr(C)]
pub struct Cursor<'a, const N: usize> {
    rows: std::slice::Iter<'a, Row>,
    state: &'a State<N>,
}
fn cost<const N: usize>(r: &Row, st: &State<N>) -> Result<(usize, u64), Error> {
    let Some(lots) = r.size else {
        return Err(Error::BadSize);
    };
    let id = r.asset;
    clearinghouses::get(&st.houses, id / 10000);
    let [a, b] = best(&select(id, st).prices);
    let empty = (a == 0) | (b == 0);
    let mid = a.midpoint(b);
    if empty | (mid == 0) {
        let external = if id / 10000 == 0 {
            id as u32
        } else if id >= 99900000 {
            u32::MAX
        } else {
            std::hint::cold_path();
            (id + 100000) as u32
        };
        return Err(Error::Empty(external));
    }
    let prod = mid
        .max(r.price)
        .checked_mul(lots)
        .filter(|x| *x < i64::MAX as u64);
    let Some(prod) = prod else {
        return Err(Error::Cost);
    };
    drop(Error::Cost);
    Ok((id, prod))
}
#[inline(never)]
pub fn next<const N: usize>(
    it: &mut Cursor<N>,
    _arg: &mut u8,
    error: &mut Option<Error>,
) -> Option<Option<(usize, u64)>> {
    let r = it.rows.next()?;
    Some(match cost(r, it.state) {
        Ok(pair) => Some(pair),
        Err(e) => {
            *error = Some(e);
            None
        }
    })
}
pub type Step<const N: usize> =
    fn(&mut Cursor<N>, &mut u8, &mut Option<Error>) -> Option<Option<(usize, u64)>>;
pub static ST: Step<0x7c0> = next;
pub static ST2: Step<0x1330> = next;
fn main() {
    std::hint::black_box((ST, ST2));
}

#[cfg(test)]
mod tests {
    use super::*;
    fn row(id: usize, lots: Option<u64>) -> Row {
        Row {
            size: lots,
            pad: [0; 2],
            price: 4,
            asset: id,
            other: [0; 3],
        }
    }
    fn check<const N: usize>(step: Step<N>) {
        let mut book = Book {
            gap: [0; 21],
            prices: [0; 15],
        };
        book.prices[0..2].copy_from_slice(&[4, 7]);
        let mut st = State {
            prefix: [0; N],
            houses: vec![House([0; 162])],
            rest: [0; 0x32e8],
            dexes: vec![Dex {
                books: vec![book],
                gap: [0; 0x1e8],
            }],
        };
        let rows = [row(0, None), row(0, Some(3)), row(0, Some(u64::MAX))];
        let mut it = Cursor {
            rows: rows.iter(),
            state: &st,
        };
        let mut err = None;
        assert_eq!(step(&mut it, &mut 0, &mut err), Some(None));
        assert!(matches!(err, Some(Error::BadSize)));
        assert_eq!(step(&mut it, &mut 0, &mut err), Some(Some((0, 15))));
        assert_eq!(step(&mut it, &mut 0, &mut err), Some(None));
        assert!(matches!(err, Some(Error::Cost)));
        assert_eq!(step(&mut it, &mut 0, &mut err), None);
        st.dexes[0].books[0].prices[0] = 0;
        assert!(matches!(cost(&rows[1], &st), Err(Error::Empty(0))));
        assert!(std::panic::catch_unwind(|| cost(&row(10000, Some(1)), &st)).is_err());
    }
    #[test]
    fn st() {
        check(ST)
    }
    #[test]
    fn st2() {
        check(ST2)
    }
}
