//! Compiler probe for #115 `0x273bb10` and `0x273bd20` (`save_l4_snapshots.rs:51`).
//!
//! Only `save::save_snapshot` is claimed. Every other item is a stand-in that gives the
//! compiler the observed call, layout or destructor shape; those bodies are not matched.
#![forbid(unsafe_code)]
#![allow(dead_code)]

pub mod model {
    use std::hint::black_box;

    pub struct Item(pub u64);
    /// Offsets read by the pair: height `+0x28`, lists `+0x970` and `+0x14e0` (pointer, length).
    #[repr(C)]
    pub struct State {
        pub before_height: [u64; 5],
        pub height: u64,
        pub before_first: [u64; 295],
        pub first: Vec<Item>,
        pub before_second: [u64; 363],
        pub second: Vec<Item>,
    }
    pub type Address = [u8; 20];
    /// Opaque 56-byte row value with an out-of-line destructor.
    pub struct Value(pub Vec<Vec<u64>>, pub Vec<Vec<u64>>, pub u64);
    impl Drop for Value {
        #[inline(never)]
        fn drop(&mut self) {
            black_box(&mut self.2);
        }
    }
    pub struct Selection {
        pub name: Option<String>,
        pub include_users: bool,
        pub include_trigger_orders: bool,
        pub wide_rows: bool,
    }
    pub struct Row<const WORDS: usize>(pub [u64; WORDS]);

    pub trait List {
        fn items(state: &State) -> &[Item];
        fn row(state: &State, item: &Item) -> (Address, Value);
    }
    pub struct First;
    pub struct Second;
    impl List for First {
        #[inline(always)]
        fn items(state: &State) -> &[Item] {
            &state.first
        }
        #[inline(never)]
        fn row(state: &State, item: &Item) -> (Address, Value) {
            black_box((state, item));
            ([1; 20], Value(vec![], vec![], 1))
        }
    }
    impl List for Second {
        #[inline(always)]
        fn items(state: &State) -> &[Item] {
            &state.second
        }
        #[inline(never)]
        fn row(state: &State, item: &Item) -> (Address, Value) {
            black_box((state, item));
            ([2; 20], Value(vec![], vec![], 1))
        }
    }
}

pub mod sorted {
    use super::save::SortedRows;

    #[inline(never)]
    pub fn build<K: Ord, V>(mut rows: Vec<(K, V)>) -> SortedRows<K, V> {
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        rows.dedup_by(|current, kept| {
            let equal = current.0 == kept.0;
            if equal {
                std::mem::swap(current, kept);
            }
            equal
        });
        if rows.len() > 64 {
            SortedRows::Large(rows.into_iter().collect())
        } else {
            SortedRows::Small(rows.into())
        }
    }
}

pub mod par {
    /// Stand-in for the parallel mapped slice collected by `0x231ef30`/`0x231e880`.
    pub struct Mapped<'a, T, F> {
        pub items: &'a [T],
        pub map: F,
    }
    impl<T, F> Mapped<'_, T, F> {
        #[inline(never)]
        pub fn collect<R>(self) -> Vec<R>
        where
            F: Fn(&T) -> R,
        {
            std::hint::black_box(self.items).iter().map(self.map).collect()
        }
    }
}

pub mod file {
    use super::save::SortedRows;
    use std::hint::black_box;

    pub trait Encode {
        fn encode(&self) -> u64;
    }
    impl<K, V> Encode for SortedRows<K, V> {
        fn encode(&self) -> u64 {
            black_box(self);
            1
        }
    }
    impl<T: Encode> Encode for &T {
        fn encode(&self) -> u64 {
            (**self).encode()
        }
    }
    impl<T: Encode> Encode for (u64, T) {
        fn encode(&self) -> u64 {
            self.0 + self.1.encode()
        }
    }
    #[inline(never)]
    #[track_caller]
    pub fn write<T: Encode>(value: &T, path: &str) -> anyhow::Result<()> {
        let caller = std::panic::Location::caller();
        if value.encode() == 5 {
            return Err(anyhow::anyhow!("{path} {caller}"));
        }
        black_box(path);
        Ok(())
    }
}

pub mod orders {
    use super::model::*;
    use std::hint::black_box;

    pub fn adapt<const WORDS: usize>(row: Row<WORDS>) -> Row<WORDS> {
        row
    }
    /// Second adapter: keeps the function-pointer parameter observable to the optimizer.
    pub fn other<const WORDS: usize>(mut row: Row<WORDS>) -> Row<WORDS> {
        row.0[0] ^= 1;
        row
    }
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub fn save_orders<L: List, const WORDS: usize>(
        state: &State,
        mut name: Option<String>,
        include_users: bool,
        include_trigger_orders: bool,
        height: Option<u64>,
        path: &str,
        adapt: fn(Row<WORDS>) -> Row<WORDS>,
    ) {
        black_box((state, &mut name, include_users, include_trigger_orders, height, path, adapt, L::items(state)));
    }
}

pub mod save {
    use super::{file::*, model::*, orders::*, par::Mapped, sorted::build};
    use std::collections::{BTreeMap, VecDeque};
    use std::hint::black_box;

    pub enum SortedRows<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }

    #[inline(always)]
    fn by_address<L: List>(state: &State) -> SortedRows<Address, Value> {
        let captured = &state;
        build(Mapped { items: L::items(state), map: move |item: &Item| L::row(captured, item) }.collect())
    }

    #[inline(always)]
    fn write_rows<T: Encode>(rows: T, height: Option<u64>, path: &str) {
        let _ = match height {
            Some(height) => write(&(height, &rows), path),
            None => write(&rows, path),
        };
    }

    /// Claimed body. The caller's owning reference is promoted to the state pointer.
    #[inline(never)]
    fn save_snapshot<L: List>(selection: Option<Selection>, state: &Box<State>, path: &str, with_height: bool) {
        let state: &State = state;
        let height = if with_height { Some(state.height) } else { None };
        match selection {
            Some(Selection { include_users, include_trigger_orders, name, wide_rows }) => {
                if wide_rows {
                    save_orders::<L, 22>(state, name, include_users, include_trigger_orders, height, path, adapt::<22>)
                } else {
                    save_orders::<L, 21>(state, name, include_users, include_trigger_orders, height, path, adapt::<21>)
                }
            }
            None => write_rows(&by_address::<L>(state), height, path),
        }
    }

    /// Reachability driver, never executed.
    #[inline(never)]
    pub fn drive<L: List>(selection: fn(bool) -> Option<Selection>, state: Box<State>, path: String) {
        save_snapshot::<L>(selection(true), &state, &path, black_box(true));
        save_snapshot::<L>(selection(false), &state, &path, black_box(false));
        save_orders::<L, 22>(&state, None, true, true, None, &path, other::<22>);
        save_orders::<L, 21>(&state, None, true, true, None, &path, other::<21>);
    }
}
