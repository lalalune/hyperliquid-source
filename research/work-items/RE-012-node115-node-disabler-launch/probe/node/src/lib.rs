//! The node #115 disable worker: launch 0x5a6cfb0, future drop 0x5a59220,
//! request drop 0x5a4bab0 and the last release of the shared state 0x5a8e4c0.
extern "Rust" {
    fn release(p: *mut u8, kind: u32);
}

pub mod node_rs {
    use super::release;
    use base::Lock;
    use std::{hint::black_box, sync::Arc};
    use tokio::sync::mpsc::UnboundedSender;

    macro_rules! opaque_drop {
        ($($name:ident($words:expr) $kind:literal)*) => { $(
            pub struct $name(pub [u64; $words]);
            impl Drop for $name {
                #[inline(always)]
                fn drop(&mut self) {
                    unsafe { release(self as *mut _ as *mut u8, $kind) }
                }
            }
        )* };
    }
    opaque_drop!(State(0x130 / 8) 0 First(4) 1 Second(5) 2 Count(4) 3);

    /// Two 40-byte fields, each a sender, a counted pointer and 24 plain bytes.
    #[repr(C)]
    pub struct Feed<T> {
        sender: UnboundedSender<T>,
        count: Arc<Count>,
        rest: [u64; 3],
    }

    #[repr(u8)]
    pub enum Signer {
        Validator {
            address: [u8; 20],
            first: Arc<First>,
            second: Arc<Second>,
            left: Feed<[u64; 3]>,
            right: Feed<[u64; 5]>,
        },
        None,
    }

    impl State {
        #[inline(never)]
        fn is_main_signer(&self, address: [u8; 20]) -> bool {
            black_box((self.0[1], address)).0 == 3
        }

        #[inline(never)]
        fn check_home(&self, ip: &[u8; 4], signer: &Signer) {
            black_box((self.0[2], ip, signer as *const _));
        }
    }

    #[derive(Clone, Copy)]
    pub struct Ip([u8; 4]);

    /// A main signer needs no watcher. Anything else checks every ten seconds
    /// whether its home address or validator has been disabled.
    #[inline(never)]
    pub fn node_disabler(signer: Signer, state: Arc<Lock<State>>, home: Option<Ip>) {
        if let Signer::Validator { address, .. } = &signer {
            let address = *address;
            if state.read("is_main_signer", |state| state.is_main_signer(address)) {
                return;
            }
        }
        let ip = home.expect("Could not get home public ip");
        base::spawn("node_disabler", async move {
            loop {
                state.read("node_disabler", |state| state.check_home(&ip.0, &signer));
                base::sleep_seconds(10.0).await;
            }
        });
    }

    // Other users, so that shared glue is not inlined into a single caller.
    #[inline(never)]
    pub fn other_drops(a: Signer, b: Signer, c: Feed<[u64; 3]>, d: Feed<[u64; 5]>, e: [Arc<Lock<State>>; 2]) {
        black_box((&a, &b, &c, &d, &e));
    }

    #[inline(never)]
    pub unsafe fn other_locks(a: *mut Lock<State>, b: *mut Lock<State>) {
        std::ptr::drop_in_place(a);
        std::ptr::drop_in_place(b);
    }

    #[inline(never)]
    pub fn other_delays() {
        base::spawn("a", async {
            loop {
                base::sleep_seconds(1.0).await;
                black_box(1);
                base::sleep_seconds(2.0).await;
            }
        });
        base::spawn("b", async {
            loop {
                base::sleep_seconds(3.0).await;
                black_box(2);
                base::sleep_seconds(4.0).await;
            }
        });
    }
}
