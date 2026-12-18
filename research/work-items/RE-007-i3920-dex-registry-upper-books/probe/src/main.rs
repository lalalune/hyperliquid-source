#![forbid(unsafe_code)]
mod books;
#[path = "dex_registry/perp_dex.rs"]
mod perp_dex;

use books::Book;
use perp_dex::{get, get_mut, State};
type St = State<0x3ac0>;
type St2 = State<0x4630>;

pub fn read_st(asset: usize, st: &St) -> &Book {
    get(&st.dexes, asset / 10_000).books.read(asset % 10_000)
}

pub fn read_st2(asset: usize, st: &St2) -> &Book {
    get(&st.dexes, asset / 10_000).books.read(asset % 10_000)
}

pub fn write_st(asset: usize, st: &mut St) -> &mut Book {
    get_mut(&mut st.dexes, asset / 10_000)
        .books
        .write(asset % 10_000)
}

pub fn write_st2(asset: usize, st: &mut St2) -> &mut Book {
    get_mut(&mut st.dexes, asset / 10_000)
        .books
        .write(asset % 10_000)
}

fn main() {
    std::hint::black_box((
        read_st as *const (),
        read_st2 as *const (),
        write_st as *const (),
        write_st2 as *const (),
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use books::Books;
    use perp_dex::Row;

    fn state<const N: usize>() -> State<N> {
        State {
            prefix: [0; N],
            dexes: (1..=2)
                .map(|key| Row {
                    books: Books(
                        (0..2)
                            .map(|i| Book {
                                prefix: [key; 0xa8],
                                inner: [i; 0x78],
                            })
                            .collect(),
                    ),
                    tail: [0; 0x200 - 24],
                })
                .collect(),
        }
    }

    #[test]
    fn separate_houses_and_local_indices() {
        let mut st = state();
        let mut st2 = state();
        for (i, house, local) in [(0, 1, 0), (1, 1, 1), (10_000, 2, 0), (10_001, 2, 1)] {
            for b in [read_st(i, &st), read_st2(i, &st2)] {
                assert_eq!((b.prefix[0], b.inner[0]), (house, local));
            }
        }
        write_st(10_000, &mut st).inner[0] = 3;
        write_st2(10_001, &mut st2).inner[0] = 4;
        assert_eq!(read_st(10_000, &st).inner[0], 3);
        assert_eq!(read_st2(10_001, &st2).inner[0], 4);
        assert_eq!(read_st(0, &st).inner[0], 0);
        assert_eq!(read_st2(10_000, &st2).inner[0], 0);
    }

    #[test]
    #[should_panic(expected = "index out of bounds")]
    fn read_past_book_end() {
        let _ = read_st(2, &state());
    }

    #[test]
    #[should_panic(expected = "None")]
    fn write_past_book_end() {
        let _ = write_st2(9_999, &mut state());
    }

    #[test]
    #[should_panic(expected = "NoCh")]
    fn read_missing_dex() {
        let _ = read_st2(20_000, &state());
    }

    #[test]
    #[should_panic(expected = "NoCh")]
    fn write_missing_dex() {
        let _ = write_st(usize::MAX, &mut state());
    }
}
