// Compiled in the same module as the independent outer timeout projection.
use std::mem::ManuallyDrop;
struct Clear<'a>(&'a mut u8);
impl Drop for Clear<'_> {
    fn drop(&mut self) {
        *self.0 = 0;
    }
}

#[repr(C)]
pub struct Read<'a, const PREFIX: usize, const GAP: usize> {
    opaque: [u8; PREFIX],
    deadline: ManuallyDrop<Deadline<'a>>,
    tail: [u8; GAP],
    owned: u8,
    inner_tag: u8,
    reserved: [u8; 5],
    outer_tag: u8,
}

impl<const P: usize, const G: usize> Drop for Read<'_, P, G> {
    fn drop(&mut self) {
        if self.outer_tag == 3 && self.inner_tag == 3 {
            let _clear = Clear(&mut self.owned);
            // A suspended read owns an initialized deadline, released once.
            unsafe { ManuallyDrop::drop(&mut self.deadline) }
        }
    }
}
#[no_mangle]
pub static BODY: unsafe fn(*mut Read<'static, 232, 73>) = std::ptr::drop_in_place;
#[no_mangle]
pub static HEADER: unsafe fn(*mut Read<'static, 264, 89>) = std::ptr::drop_in_place;

#[cfg(test)]
fn exercise<const P: usize, const G: usize>() {
    for outer_tag in [0, 2, 3, 4, 255] {
        for inner_tag in [0, 2, 3, 4, 255] {
            for count in [1, 2] {
                for variant in [false, true] {
                    for fault in [0, 2] {
                        let refs = AtomicUsize::new(count);
                        let driver = if variant {
                            Driver::B(Owner(&refs))
                        } else {
                            Driver::A(Owner(&refs))
                        };
                        let read = Read {
                            opaque: [0; P],
                            deadline: ManuallyDrop::new(Deadline {
                                driver,
                                timer: Timer([fault; 12]),
                            }),
                            tail: [0; G],
                            owned: 1,
                            inner_tag,
                            reserved: [0; 5],
                            outer_tag,
                        };
                        let active = outer_tag == 3 && inner_tag == 3;
                        assert_eq!(
                            std::panic::catch_unwind(move || drop(read)).is_err(),
                            active && fault == 2
                        );
                        assert_eq!(refs.load(Ordering::Relaxed), count - usize::from(active));
                    }
                }
            }
        }
    }
    println!("prefix {P} gap {G} 200 read cases");
}
#[test]
fn both_reads() {
    exercise::<232, 73>();
    exercise::<264, 89>();
}
