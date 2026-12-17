//! Offline projection of #115's no-waiter refund, after the queue check.
//! Input lines contain an initial packed word and a residual permit count.
use node115_packed_word_step::{WordStep, try_decrement};
use std::io::{self, BufRead};
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, PartialEq)]
enum Refund {
    NoRemainder,
    AmountRejected,
    TotalExceeded,
    Added,
}

/// Project the two failure edges as distinct outcomes. TotalExceeded leaves
/// the addition visible. Use only on synthetic state without waiters.
fn refund(word: &AtomicU64, remaining: u64) -> Refund {
    const LIMIT: u64 = 1 << 61;
    if remaining == 0 {
        return Refund::NoRemainder;
    }
    if remaining >= LIMIT {
        return Refund::AmountRejected;
    }
    let old = word.fetch_add(remaining * 2, Ordering::SeqCst);
    if (old >> 1) + remaining >= LIMIT {
        Refund::TotalExceeded
    } else {
        Refund::Added
    }
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let (initial, amount) = line.split_once(' ').unwrap();
        let word = AtomicU64::new(initial.parse().unwrap());
        let route = refund(&word, amount.parse().unwrap());
        let after = word.load(Ordering::SeqCst);
        let next = match try_decrement(&word) {
            WordStep::FlagGate => "flag",
            WordStep::EmptyGate => "empty",
            WordStep::Decremented => "taken",
        };
        println!("{route:?} {after} {next} {}", word.load(Ordering::SeqCst));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closure_between_acquisition_and_denial_survives_refund() {
        let word = AtomicU64::new(2);
        assert_eq!(try_decrement(&word), WordStep::Decremented);
        word.fetch_or(1, Ordering::SeqCst);
        assert_eq!(refund(&word, 1), Refund::Added);
        assert_eq!(try_decrement(&word), WordStep::FlagGate);
        assert_eq!(word.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn only_the_second_failure_commits_even_on_wrap() {
        let word = AtomicU64::new(u64::MAX);
        assert_eq!(refund(&word, 1 << 61), Refund::AmountRejected);
        assert_eq!(word.load(Ordering::SeqCst), u64::MAX);
        assert_eq!(refund(&word, 1), Refund::TotalExceeded);
        assert_eq!(word.load(Ordering::SeqCst), 1);
    }
}
