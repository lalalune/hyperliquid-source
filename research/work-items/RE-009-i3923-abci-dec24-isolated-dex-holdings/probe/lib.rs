//! What every account holds on dexes whose markets are all isolated-only. Compile-only.
use indexmap::IndexMap;
use l1::{amount, Account, Chain, Class, Dex, Row, Switches, User};
use rayon::prelude::*;
use std::collections::BTreeSet;

#[global_allocator]
static ALLOC: jem::Jem = jem::Jem;

#[inline(never)]
pub fn holdings(accounts: &IndexMap<User, Account>, switches: &Switches, dexes: &Vec<Dex>, chain: &Chain) -> Vec<Row> {
    let of_user = |user: User, class: Class| -> Option<Vec<(usize, i64)>> {
        if switches.skips(class) {
            return None;
        }
        let held: Vec<_> = dexes
            .iter()
            .filter_map(|dex| {
                let user = &user;
                if *chain == Chain::C && dex.is_deployer(user) {
                    return None;
                }
                if dex.assets().any(|asset| !dex.info(asset).only_isolated) {
                    return None;
                }
                let held = amount(dex, &{ *user }, 4, dex.mode);
                (held > 0).then_some((dex.index, held))
            })
            .collect();
        if held.is_empty() { None } else { Some(held) }
    };
    let of_user = &of_user;
    accounts
        .par_iter()
        .filter_map(|(user, account)| {
            let held = of_user(*user, account.2)?;
            Some((*user, held))
        })
        .collect()
}

/// A second caller, so that `holdings` keeps a body of its own.
#[inline(never)]
pub fn counts(accounts: &IndexMap<User, Account>, switches: &Switches, dexes: &Vec<Dex>, chain: &Chain) -> BTreeSet<u64> {
    holdings(accounts, switches, dexes, chain).iter().map(|row| row.1.len() as u64).collect()
}

/// Unrelated users of rayon and of the sort, one module each. They only decide how rustc groups functions
/// into codegen units; no body compiled from them is compared with #115.
macro_rules! ballast {
    (join $($join:ident $n:literal)*; update $($update:ident $w:literal)*; sort $($sort:ident $t:ty)*) => {
        $(pub mod $join {
            pub fn f(a: &mut Vec<u64>, b: &mut Vec<[u32; $n]>) -> (usize, usize) {
                rayon::join(
                    || {
                        a.push($n);
                        a.len()
                    },
                    || {
                        b.pop();
                        b.len()
                    },
                )
            }
        })*
        $(pub mod $update {
            use rayon::prelude::*;
            pub fn f(values: &mut [[u32; $w]]) {
                values.par_iter_mut().for_each(|x| x[0] ^= $w + x[1])
            }
        })*
        $(pub mod $sort {
            pub fn f(values: &mut Vec<$t>) -> usize {
                values.sort();
                values.len()
            }
        })*

        #[no_mangle]
        pub fn roots() {
            use std::hint::black_box;
            black_box(l1::push as fn(_, _));
            black_box(holdings as fn(_, _, _, _) -> _);
            black_box(counts as fn(_, _, _, _) -> _);
            $(black_box($join::f as fn(_, _) -> _);)*
            $(black_box($update::f as fn(_));)*
            $(black_box($sort::f as fn(_) -> _);)*
        }
    };
}

ballast!(
    join j3 3 j4 4 j5 5 j6 6 j7 7 j8 8 j9 9 j10 10 j11 11 j12 12 j13 13 j14 14;
    update u3 3 u4 4 u5 5 u6 6 u7 7;
    sort s8 u8 s16 u16 s32 u32
);
