// SPDX-License-Identifier: MIT
// RE-010 #3919. Isolate the iterator expression in exchange::question_settlement.
// Only the object build uses the #115 allocator interface.
#[cfg(object_build)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn collect_rows(
    losers: Vec<(u64, String)>,
    winner_outcome: u64,
    winner_desc: String,
) -> Vec<(u64, f64, String)> {
    let to_settle: Vec<(u64, f64, String)> = losers
        .into_iter()
        .map(|(outcome_id, description)| (outcome_id, 0.0_f64, description))
        .chain(std::iter::once((winner_outcome, 1.0_f64, winner_desc)))
        .collect();
    to_settle
}

#[cfg(object_build)]
fn main() {
    std::hint::black_box(collect_rows as fn(_, _, _) -> _);
}

#[cfg(not(object_build))]
fn main() {
    use std::io::{self, BufRead};
    // The last pair is the winner. Print exact binary64 bits and String sizes.
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut words = line.split_ascii_whitespace();
        let mut rows = Vec::new();
        while let Some(id) = words.next() {
            let len = words.next().unwrap().parse().unwrap();
            rows.push((id.parse().unwrap(), "s".repeat(len)));
        }
        let owners: Vec<_> = rows.iter().map(|(_, s)| s.as_ptr()).collect();
        let (id, desc) = rows.pop().unwrap();
        let result = collect_rows(rows, id, desc);
        print!("{} {}", result.capacity(), result.len());
        for (i, (key, fraction, value)) in result.iter().enumerate() {
            assert_eq!(value.as_ptr(), owners[i]);
            print!(
                " {} {} {} {}",
                key,
                fraction.to_bits(),
                value.capacity(),
                value.len()
            );
        }
        println!();
    }
}
