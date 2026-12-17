//! Entry to TC row verification, #115 VA 0x564b510..0x564b5e4.
//! The caller at 0x5960785 supplies three context words followed by
//! a 32-byte producer. Words that represent addresses remain opaque.
use std::sync::atomic::AtomicBool;

#[repr(C)]
pub struct Task {
    pub context: [usize; 3],
    pub producer: [usize; 4],
}

/// Shared cancellation starts clear. Unit references stand for operations
/// whose addresses are passed through the consumer without captured data.
#[repr(C)]
pub struct Consumer<'a> {
    pub identity: &'a (),
    pub reduce: &'a (),
    pub cancelled: &'a AtomicBool,
    pub task: &'a Task,
}

#[repr(C)]
pub struct MappedConsumer<'a> {
    pub consumer: Consumer<'a>,
    pub map: &'a (),
}

/// Boundaries for the inline-row join and the flat pointer-pair producer.
/// Choosing a backend supplies the scheduler and the result representation.
pub trait Backend {
    type Output;
    fn join(rows: &[usize; 4], fold: MappedConsumer<'_>) -> Self::Output;
    fn flat(rows: &[usize; 3], consumer: Consumer<'_>) -> Self::Output;
}

/// Select the producer using the entire first word. Only the flat branch
/// skips it, passing the capacity, buffer and pair count to its backend.
#[inline(never)]
pub fn dispatch<B: Backend>(task: &Task) -> B::Output {
    let cancelled = AtomicBool::new(false);
    let identity = ();
    let reduce = ();
    let consumer = Consumer {
        identity: &identity,
        reduce: &reduce,
        cancelled: &cancelled,
        task,
    };
    let rows = task.producer;
    if rows[0] != 0 {
        // The join path also retains the producer with its mapping operation.
        let mapped = (task.producer, ());
        B::join(
            &rows,
            MappedConsumer {
                consumer,
                map: &mapped.1,
            },
        )
    } else {
        let [_, tail @ ..] = &rows;
        B::flat(tail, consumer)
    }
}
