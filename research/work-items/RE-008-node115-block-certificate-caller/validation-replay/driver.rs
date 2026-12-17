use adapter::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::mem::MaybeUninit;
#[path = "../../../../src/node115-certificate-caller/src/owners.rs"]
mod owners;
use owners::*;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Mutex;
static CALLS: Mutex<Vec<u8>> = Mutex::new(Vec::new());

mod callbacks {
    use super::*;

    #[no_mangle]
    fn check(_: &Pair, d: &[u8; 50]) -> Result<(), Error> {
        match d[0] {
            47 => std::panic::panic_any(47u8),
            46 => Ok(()),
            tag @ 0..=45 => {
                // Every discriminant through 45 is represented.
                let kind = unsafe { std::mem::transmute::<u8, ErrorTag>(tag) };
                Err(Error(kind, [MaybeUninit::new(d[1]); 71]))
            }
            _ => unreachable!(),
        }
    }
    #[no_mangle]
    fn release_block(_: &mut Block) {
        CALLS.lock().unwrap().push(0);
    }
    #[no_mangle]
    fn release_list(_: &mut List) {
        CALLS.lock().unwrap().push(1);
    }
}

fn run(tag: u8, fill: u8, strong: [usize; 2]) {
    let mut counts = strong.map(AtomicUsize::new);
    let [a, b] = &mut counts;
    let pair = Pair(Block(a), List(b));
    let mut model = [pair.0 .0, pair.1 .0].map(|p| OwnerSnapshot {
        address: p as u64,
        strong: unsafe { (*p).load(Ordering::Relaxed) } as u64,
        weak: 2,
    });
    let mut descriptor = [fill; 50];
    descriptor[0] = tag;
    let native = catch_unwind(|| adapt(pair, &descriptor));
    let mut expected = [!fill; 72];
    match native {
        Ok(Ok(p)) => {
            assert_eq!(tag, 46);
            expected[0] = 46;
            expected[8..16].copy_from_slice(&(p.0 .0 as u64).to_le_bytes());
            expected[16..24].copy_from_slice(&(p.1 .0 as u64).to_le_bytes());
            std::mem::forget(p);
        }
        Ok(Err(e)) => {
            expected[0] = e.0 as u8;
            for (dst, src) in expected[1..].iter_mut().zip(e.1) {
                // The validator initializes every payload byte on failure.
                *dst = unsafe { src.assume_init() };
            }
        }
        Err(e) => assert_eq!(e.downcast_ref::<u8>(), Some(&47)),
    }
    let mut calls = vec![];
    let mut list = AttachmentList {
        data: 80,
        capacity: 1,
        entries: &[],
        pool: &mut [],
    };
    let mut out = [!fill; 72];
    let result = catch_unwind(AssertUnwindSafe(|| {
        list.validate(
            &mut out,
            [fill; 72],
            &mut model,
            |scratch| {
                if tag == 47 {
                    std::panic::panic_any(47u8);
                }
                scratch[0] = tag;
                Ok::<_, ()>(())
            },
            |event| {
                calls.push(match event {
                    OwnerEvent::BlockContents => 0,
                    OwnerEvent::Storage {
                        address: 80,
                        size: 40,
                    } => 1,
                    _ => panic!("unexpected release"),
                })
            },
        )
    }));
    if tag == 47 {
        assert_eq!(result.unwrap_err().downcast_ref::<u8>(), Some(&47));
    } else {
        result.unwrap().unwrap();
    }
    assert_eq!(expected, out);
    assert_eq!(calls, *CALLS.lock().unwrap());
    CALLS.lock().unwrap().clear();
    assert_eq!(
        model.map(|o| o.strong),
        counts.map(|c| c.into_inner() as u64)
    );
}

fn main() {
    std::panic::set_hook(Box::new(|info| {
        if info.payload().downcast_ref::<u8>() != Some(&47) {
            eprintln!("{info}");
        }
    }));
    for tag in 0..=47 {
        for fill in [0, 1, 0x55, 0xaa, 0xff] {
            for a in [1, 2, usize::MAX / 2] {
                for b in [1, 2, usize::MAX / 2] {
                    run(tag, fill, [a, b]);
                }
            }
        }
    }
    println!("2160 comparisons passed (2070 rejection, 45 transfer, 45 unwind)");
}
