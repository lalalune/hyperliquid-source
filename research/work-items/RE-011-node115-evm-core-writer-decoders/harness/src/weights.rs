//! Weight only, not compared. rustc splits generic code into codegen units by module and size.
//! Extra instances of the two library modules below keep the unit layout that #115 shows:
//! word checks stay separate functions until the ThinLTO step. The tuple types are arbitrary.
use alloy_sol_types::sol_data::Uint;
use alloy_sol_types::{Error, SolType};
use std::hint::black_box as keep;

type Check<T> = for<'a, 'b> fn(&'a <T as SolType>::Token<'b>) -> bool;
type Fail<T> = for<'a, 'b> fn(&'a <T as SolType>::Token<'b>) -> Error;

macro_rules! tuples {
    ($first:literal: $($second:literal)+) => {
        $(tuples!(@ $first $second 80);
        tuples!(@ $first $second 88);
        tuples!(@ $first $second 96);
        tuples!(@ $first $second 104);
        tuples!(@ $first $second 112);)+
    };
    (@ $a:literal $b:literal $c:literal) => {
        keep(<(Uint<$a>, Uint<$b>, Uint<$c>, Uint<120>, Uint<136>) as SolType>::valid_token
            as Check<(Uint<$a>, Uint<$b>, Uint<$c>, Uint<120>, Uint<136>)>);
        keep(Error::type_check_fail_token::<(Uint<$a>, Uint<$b>, Uint<$c>, Uint<120>)>
            as Fail<(Uint<$a>, Uint<$b>, Uint<$c>, Uint<120>)>);
    };
}

pub fn run() {
    tuples!(16: 24 40 48 56 72);
    tuples!(24: 16 40 48 56 72);
    tuples!(40: 16 24 48 56 72);
    tuples!(48: 16 24 40 56 72);
    tuples!(56: 16 24 40 48 72);
    tuples!(72: 16 24 40 48 56);
}
