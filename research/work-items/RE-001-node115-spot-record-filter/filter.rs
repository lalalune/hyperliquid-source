#![allow(dead_code)]
// Only Entry is inspected. Other variants and the destructor model layout and unwinding.
#[repr(C)]
struct Head<T> {
    first: T,
    id: u64,
    other: [u64; 2],
    value: f64,
}
#[repr(C)]
struct Full {
    head: Head<(Vec<Opaque>, [u64; 11])>,
    gap: [u8; 145],
    flag: u8,
    rest: [u8; 7],
}
#[repr(C)]
struct Short {
    head: Head<(Vec<Opaque>, [u64; 11])>,
    gap: [u8; 112],
    flag: u8,
    rest: [u8; 7],
}
enum Inner {
    Short(u64, Short),
    Full(Full),
    Empty,
}
#[repr(u64)]
pub enum Kind {
    A,
    B,
}
enum Row {
    Empty,
    Entry(Inner),
    Text([Vec<u8>; 26]),
    Batch(Vec<Opaque>),
    One(Opaque),
    Event(Opaque),
    Whole(Kind, [u64; 88]),
}
const _: () = assert!(std::mem::size_of::<Row>() == 712);
struct Opaque([u64; 17]);
impl Drop for Opaque {
    #[inline(never)]
    fn drop(&mut self) {
        if std::hint::black_box(false) {
            panic!()
        }
    }
}
impl Inner {
    fn parts(&mut self) -> Option<(&mut Head<(Vec<Opaque>, [u64; 11])>, &u8)> {
        if std::mem::discriminant(self) == std::mem::discriminant(&Self::Empty) {
            return None;
        }
        match self {
            Self::Full(s) => Some((&mut s.head, &s.flag)),
            Self::Short(_, s) => Some((&mut s.head, &s.flag)),
            Self::Empty => None,
        }
    }
}
#[inline(never)]
fn update(rows: &mut Vec<Row>, id: u64, value: f64, restrict: u8) {
    rows.retain_mut(|row| {
        let Row::Entry(inner) = row else { return true };
        let Some((head, flag)) = inner.parts() else {
            return true;
        };
        std::hint::cold_path();
        if head.id == id {
            if restrict != 0 && *flag == 0 {
                return false;
            }
            head.value = value;
        }
        true
    })
}
fn main() {
    std::hint::black_box(update as *const ());
}
