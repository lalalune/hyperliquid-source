#![forbid(unsafe_code)]
pub mod tc_dispatch;
use std::sync::atomic::Ordering;
use tc_dispatch::*;

pub struct Observe;
impl Backend for Observe {
    type Output = [usize; 9];

    #[inline(never)]
    fn join(rows: &[usize; 4], fold: MappedConsumer<'_>) -> Self::Output {
        let (rows, fold) = std::hint::black_box((rows, fold));
        let [a, b, c] = fold.consumer.task.context;
        let [p, q, r, s] = *rows;
        [
            1,
            p,
            q,
            r,
            s,
            a,
            b,
            c,
            fold.consumer.cancelled.load(Ordering::Relaxed) as usize,
        ]
    }

    #[inline(never)]
    fn flat(rows: &[usize; 3], consumer: Consumer<'_>) -> Self::Output {
        let (rows, consumer) = std::hint::black_box((rows, consumer));
        let [a, b, c] = consumer.task.context;
        let [q, r, s] = *rows;
        [
            0,
            0,
            q,
            r,
            s,
            a,
            b,
            c,
            consumer.cancelled.load(Ordering::Relaxed) as usize,
        ]
    }
}

pub fn observe(task: &Task) -> [usize; 9] {
    dispatch::<Observe>(task)
}

#[test]
fn routes_by_the_full_leading_word_and_starts_clear() {
    for selector in [0, 1, 2, 1 << 32, 1 << 63, usize::MAX] {
        for count in [0, 1, usize::MAX] {
            let task = Task {
                context: [11, 12, 13],
                producer: [selector, 14, 15, count],
            };
            let output = observe(&task);
            assert_eq!(
                output,
                [
                    usize::from(selector != 0),
                    selector,
                    14,
                    15,
                    count,
                    11,
                    12,
                    13,
                    0
                ]
            );
        }
    }
}
