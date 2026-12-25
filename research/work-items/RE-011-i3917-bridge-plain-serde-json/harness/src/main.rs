use h::{types::*, users};
use std::hint::black_box;
fn main() {
    black_box(h::pretty as fn(&Deposits, &Withdrawals) -> _);
    black_box(h::named as fn(&Deposits, &Withdrawals) -> _);
    black_box(h::all_owned as fn(&Deposits, &Withdrawals) -> _);
    black_box(users::pretty as fn(&users::All) -> _);
    black_box(users::named as fn(&users::All) -> _);
    black_box(users::owned as fn(&users::All) -> _);
}
