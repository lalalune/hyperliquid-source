//! Link the matched adapter object from validation-replay to local callbacks.
use adapter::*;
use node115_certificate_caller::{
    AttachmentBytes, AttachmentList, OwnerEvent, OwnerSnapshot, Release, RetainedRow,
};
use std::{
    mem::MaybeUninit,
    panic::{catch_unwind, panic_any, AssertUnwindSafe},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Mutex,
    },
};
static EVENTS: Mutex<Vec<(u8, bool)>> = Mutex::new(Vec::new());
mod callbacks {
    use super::*;
    #[no_mangle]
    fn check(_: &Pair, d: &[u8; 50]) -> Result<(), Error> {
        assert!(d[0] < 46);
        let tag = unsafe { std::mem::transmute::<u8, ErrorTag>(d[0]) };
        Err(Error(tag, [MaybeUninit::new(d[1]); 71]))
    }
    #[no_mangle]
    fn release_block(_: &mut Block) {
        EVENTS.lock().unwrap().push((0, std::thread::panicking()));
        panic_any(73u8)
    }
    #[no_mangle]
    fn release_list(_: &mut List) {
        EVENTS.lock().unwrap().push((1, std::thread::panicking()));
    }
}

fn main() {
    std::panic::set_hook(Box::new(|info| {
        if info.payload().downcast_ref::<u8>() != Some(&73) {
            eprintln!("{info}");
        }
    }));
    let mut n = 0;
    for tag in 0..46 {
        for list_count in [1, 2, usize::MAX / 2] {
            for weak in [1, 2] {
                for list_weak in [1, 2] {
                    for fault in [48, 152, 192, 424, 528, 568, 776] {
                        let mut a = AtomicUsize::new(1);
                        let mut b = AtomicUsize::new(list_count);
                        let mut descriptor = [!tag; 50];
                        descriptor[0] = tag;
                        let pair = Pair(Block(&mut a), List(&mut b));
                        let native = catch_unwind(|| adapt(pair, &descriptor)).err().unwrap();
                        assert_eq!(native.downcast_ref::<u8>(), Some(&73));
                        let mut image = [0u8; 872];
                        let offsets = [48, 152, 192, 424, 528, 568, 776];
                        for i in offsets {
                            image[i - 1] = 128;
                        }
                        let row = RetainedRow {
                            owner: &image,
                            descriptor: &descriptor,
                        };
                        let owner = |address, strong, weak| OwnerSnapshot {
                            address,
                            strong,
                            weak,
                        };
                        let mut owners =
                            [owner(16, 1, weak), owner(32, list_count as u64, list_weak)];
                        let mut child = [AttachmentBytes {
                            owner: owner(64, 2, 1),
                            data: 88,
                            capacity: 9,
                        }];
                        let mut list = AttachmentList {
                            data: 80,
                            capacity: 2,
                            entries: &[0, 0],
                            pool: &mut child,
                        };
                        let mut out = [0; 72];
                        let mut events = vec![];
                        let mut trees = vec![];
                        let mut frees = vec![];
                        let err = catch_unwind(AssertUnwindSafe(|| {
                            list.validate(
                                &mut out,
                                [!tag; 72],
                                &mut owners,
                                |scratch| {
                                    scratch[0] = tag;
                                    Ok::<_, ()>(())
                                },
                                |e| {
                                    if e == OwnerEvent::BlockContents {
                                        events.push((0, std::thread::panicking()));
                                    }
                                    row.expand_release(e, |r| match r {
                                        Release::CertificateTree { offset }
                                        | Release::TimeoutTree { offset } => {
                                            trees.push(offset);
                                            if offset == fault {
                                                panic_any(73u8);
                                            }
                                        }
                                        Release::Storage { address, size } => {
                                            assert!(std::thread::panicking());
                                            assert_eq!(trees, offsets);
                                            frees.push((address, size));
                                            if address == 80 {
                                                events.push((1, true));
                                            }
                                        }
                                        _ => unreachable!(),
                                    });
                                },
                            )
                        }))
                        .unwrap_err();
                        assert_eq!(err.downcast_ref::<u8>(), Some(&73));
                        assert_eq!(out[0], tag);
                        assert_eq!(out[1..], [!tag; 71]);
                        assert_eq!(trees, offsets);
                        assert_eq!(
                            owners.map(|o| o.strong),
                            [
                                a.load(Ordering::Relaxed) as u64,
                                b.load(Ordering::Relaxed) as u64
                            ]
                        );
                        assert_eq!(events, *EVENTS.lock().unwrap());
                        EVENTS.lock().unwrap().clear();
                        let mut expected = vec![];
                        if weak == 1 {
                            expected.push((16, 872));
                        }
                        let last = list_count == 1;
                        if last {
                            expected.extend([(88, 9), (64, 40), (80, 80)]);
                            if list_weak == 1 {
                                expected.push((32, 40));
                            }
                        }
                        assert_eq!(frees, expected);
                        assert_eq!(
                            owners.map(|o| o.weak),
                            [weak - 1, list_weak - u64::from(last)]
                        );
                        assert_eq!(
                            child[0].owner,
                            if last {
                                owner(64, 0, 0)
                            } else {
                                owner(64, 2, 1)
                            }
                        );
                        n += 1;
                    }
                }
            }
        }
    }
    assert_eq!(n, 3864);
    println!("{n} adapter unwind comparisons passed");
}
