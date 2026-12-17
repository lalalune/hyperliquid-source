//! Other users of the shared bodies, kept apart from the rejection task.
use crate::connections::{Greeting, Ip, L1Map, Log, SignatureMaps};
use base::records::{put, renew, Writer};
use net_utils::tcp::asynchronous::Stream;
use std::{collections::BTreeMap, hint::black_box};

// Other users, so that shared code is not inlined into a single caller.
#[inline(never)]
pub fn others(log: &Log, name: &'static str, ip: Ip, text: String, more: Vec<Log>) {
    let now = log.lock().append((name, ip, text.clone())).naive_utc();
    let record = (now, (name, ip, text));
    if let Some(liner) = &mut log.lock().liner {
        put(liner, &now, &record);
        renew(liner, &record);
    }
    drop(more);
}

#[inline(never)]
pub fn other_tasks(mut a: Stream, mut b: Stream, log: Log, sides: [SignatureMaps; 2], greetings: [Greeting; 2]) {
    let [left, right] = sides;
    let [first, second] = greetings;
    tokio::spawn(async move {
        loop {
            let sent = a.write_frame(&[1, 2, 3], None).await;
            black_box((&sent, &left, &first));
            log.lock().flush();
        }
    });
    tokio::spawn(async move {
        loop {
            let sent = b.write_frame(&[3, 2, 3], None).await;
            black_box(&sent);
            let sent = b.write_frame(&[3, 2], None).await;
            black_box((&sent, &right, &second));
        }
    });
}

#[inline(never)]
pub unsafe fn other_drops(a: [*mut Writer; 2], b: [*mut Stream; 2], c: [*mut Greeting; 2], d: [*mut SignatureMaps; 2], e: [*mut L1Map; 2]) {
    for at in a {
        std::ptr::drop_in_place(at);
    }
    for at in b {
        std::ptr::drop_in_place(at);
    }
    for at in c {
        std::ptr::drop_in_place(at);
    }
    for at in d {
        std::ptr::drop_in_place(at);
    }
    for at in e {
        std::ptr::drop_in_place(at);
    }
}

/// Other users of the map iterator.
#[inline(never)]
pub fn other_maps(maps: Vec<BTreeMap<u64, [u64; 11]>>, last: BTreeMap<u64, [u64; 11]>) -> u64 {
    let mut sum = 0u64;
    for map in maps {
        for (key, value) in map {
            sum ^= key ^ value[3];
        }
    }
    for (key, value) in last {
        sum = sum.rotate_left(3) ^ key ^ value[5];
    }
    sum
}

/// Other typed writes, which keep the encoder in a codegen unit of its own.
macro_rules! other_writes {
    ($($name:ident $kind:ty)*) => { $(
        #[inline(never)]
        pub fn $name(mut stream: Stream, value: $kind) {
            tokio::spawn(async move {
                let sent = stream.write_bincode(&value, true, stringify!($name)).await;
                black_box(&sent);
            });
        }
    )* };
}

pub mod writes {
    use super::*;
    other_writes!(w0 Vec<u64> w1 Vec<u32> w2 Vec<Vec<u64>> w3 Vec<(u64, u64)> w4 Vec<Vec<u32>> w5 Vec<Vec<(u64, u64)>>);
}

/// Typed writes that are polled in place. They only make the encoders' codegen unit larger,
/// which keeps it apart from the unit that polls the rejection task.
#[cfg(feature = "encoders")]
pub mod encoders {
    use super::*;
    use std::{future::Future, pin::Pin};
    macro_rules! futures {
        ($($name:ident $kind:ty)*) => { $(
            #[inline(never)]
            pub fn $name<'a>(stream: &'a mut Stream, value: &'a $kind) -> Pin<Box<dyn Future<Output = bool> + 'a>> {
                Box::pin(async move { stream.write_bincode(value, false, stringify!($name)).await.is_ok() })
            }
        )* };
    }
    futures!(e0 Vec<(u32, u64)> e1 Vec<(u64, u32)> e2 Vec<(u32, u32)>);
}
