//! Negative source-shape probe for #115 0x2c5bac0; not an identity reconstruction.
use std::collections::BTreeMap;
use std::hint::black_box;
use std::mem::{replace, MaybeUninit};
use std::panic::Location;
use support::{diagnostic, is_zero, Address, Error, Questions};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone, Copy, PartialEq)]
#[repr(u8)]
pub enum Status {
    Other = 0,
    Settled = 0x25,
    Last,
}

#[repr(C)]
pub struct Exchange {
    before: [u64; 27],
    questions: Questions, // +0xd8
    between: [u64; 50],
    failed: bool, // +0x2a8
    gap: [u64; 280],
    marks: [u64; 1],
    affected: BTreeMap<Address, ()>, // +0xb78
    tail: [u64; 363],
    other_affected: BTreeMap<Address, ()>, // +0x16e8
}

#[cfg_attr(feature = "helper", inline(always))]
#[cfg_attr(not(feature = "helper"), inline(never))]
fn insert_user(set: &mut BTreeMap<Address, ()>, user: &mut Address) -> bool {
    #[cfg(not(feature = "helper"))]
    { set.insert(replace(user, Address([0; 20])), ()).is_none() }
    #[cfg(feature = "helper")]
    { set.entry(replace(user, Address([0; 20]))).or_insert(()); true }
}

macro_rules! venue {
    ($settle_outcome:ident, $settle:ident, $record:ident, $affected:ident, $mark:literal) => {
        impl Exchange {
            /// Stand-in for the separately compiled settlement.
            #[inline(never)]
            fn $settle(&mut self, outcome: u64, price: f64, details: String) -> Status {
                assert!(black_box(outcome) != $mark);
                self.marks[0] = black_box(details.len() as u64) + black_box(price) as u64;
                black_box(Status::Other)
            }

            fn $record(&mut self, failed: bool, user: Address) -> Result<(), Error> {
                if !failed {
                    return Ok(());
                }
                self.failed = true;
                diagnostic(4, Location::caller());
                // The two wrappers only size stack slots; see the README.
                let tested = (user, 0u8);
                if !is_zero(&tested.0) {
                    self.$affected.entry(user).or_insert(());
                }
                Err(Error::Rejected)
            }

            #[inline(never)]
            fn $settle_outcome(&mut self, price: f64, user: &&Address, outcome: u64, details: String) -> Result<(), Error> {
                if !price.is_finite() || price < 0.0 || price > 1.0 {
                    return Err(Error::Invalid("invalid settlement price"));
                }
                let fallback = self.questions.fallback(outcome, price)?;
                let status = self.$settle(outcome, price, details);
                let failed = match fallback {
                    Some(other) => {
                        status != Status::Settled || self.$settle(other, 0.0, String::new()) != Status::Settled
                    }
                    None => status != Status::Settled,
                };
                self.$record(failed, **user)
            }
        }
    };
}
venue!(settle_outcome_a, settle_books_a, record_a, affected, 5);
venue!(settle_outcome_b, settle_books_b, record_b, other_affected, 6);

#[inline(never)]
fn fixed(x: &mut Exchange, user: &Address, outcome: u64) -> bool {
    x.settle_outcome_a(0.5, &user, outcome, String::from("a")).is_err()
        | x.settle_outcome_b(0.5, &user, outcome, String::from("b")).is_err()
        | insert_user(&mut x.affected, &mut { *user })
}

#[inline(never)]
fn given(x: &mut Exchange, price: f64, user: &Address, details: [String; 2]) -> Result<(), Error> {
    let [a, b] = details;
    x.settle_outcome_a(price, &user, 7, a)?;
    x.settle_outcome_b(price, &user, 7, b)
}

fn main() {
    black_box(fixed as fn(&mut Exchange, &Address, u64) -> bool);
    black_box(given as fn(&mut Exchange, f64, &Address, [String; 2]) -> Result<(), Error>);
}
