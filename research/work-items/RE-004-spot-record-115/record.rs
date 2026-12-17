
// Appended to product.rs in the replay so these tests exercise the same private fields.
#[no_mangle]
pub fn record_destructor() -> unsafe fn(*mut Rec) {
    std::ptr::drop_in_place
}

#[test]
fn drop_cases() {
    use std::mem::ManuallyDrop;
    fn buffer(case: usize) -> Buffer {
        match case {
            0 => None,
            1 => Some(Vec::new()),
            n => Some(vec![[17; 4]; n]),
        }
    }
    for first in 0..3 {
        for inner in 0..3 {
            for tag in 0..3 {
                let extra = match tag {
                    0 => Some(Sub::A([0; 4], buffer(inner), [0; 9])),
                    1 => Some(Sub::B([0; 4], buffer(inner), [0; 9])),
                    _ => None,
                };
                let mut record = ManuallyDrop::new(Rec {
                    kind: Kind::A,
                    start: [0; 6],
                    fields: Fields { first: buffer(first), extra },
                    end: [0; 10],
                });
                // Fully initialized owned value. ManuallyDrop prevents a second release.
                unsafe { record_destructor()(&mut *record) };
            }
        }
    }
}
