type Rows = Option<Vec<[u64; 4]>>;
type Row = [u64; 4];
#[repr(C)]
struct InnerRows {
    capacity: isize,
    ptr: std::ptr::NonNull<Row>,
    len: usize,
}

impl From<Option<Vec<Row>>> for InnerRows {
    fn from(rows: Option<Vec<Row>>) -> Self {
        match rows {
            None => Self {
                capacity: isize::MIN,
                ptr: std::ptr::NonNull::dangling(),
                len: 0,
            },
            Some(v) => {
                let (ptr, len, capacity) = v.into_raw_parts();
                Self {
                    capacity: capacity as isize,
                    ptr: std::ptr::NonNull::new(ptr).unwrap(),
                    len,
                }
            }
        }
    }
}

impl Drop for InnerRows {
    #[inline(always)]
    fn drop(&mut self) {
        if self.capacity > 0 {
            // SAFETY: only the Some branch with owned Vec storage can set
            // a positive capacity. The three raw parts remain unmodified.
            unsafe {
                drop(Vec::from_raw_parts(
                    self.ptr.as_ptr(),
                    self.len,
                    self.capacity as usize,
                ))
            }
        }
    }
}

#[repr(u32)]
enum Side<R> {
    A([u64; 4], R),
    B([u64; 4], R),
}
#[repr(C)]
struct Portion<R = Rows> {
    inner: Option<Side<R>>,
    rest: [u64; 9],
    outer: std::mem::ManuallyDrop<Rows>,
}
impl<R> Drop for Portion<R> {
    #[inline(always)]
    fn drop(&mut self) {
        // SAFETY: the private field is initialized with the record, never
        // extracted, and dropped once here before automatic inner cleanup.
        unsafe { std::mem::ManuallyDrop::drop(&mut self.outer) }
    }
}
#[repr(C)]
struct Pair {
    head: [u64; 7],
    a: Portion<InnerRows>,
    gap: [u64; 17],
    b: Portion<InnerRows>,
    tail: [u64; 17],
}
#[repr(C)]
struct Prefix(String, String, Vec<Prefix>, String, [u64; 9]);
#[repr(C)]
struct Short(Prefix, Rows);
#[repr(C)]
struct Long(Prefix, Rows, u64);
enum Single {
    A(Short),
    B(Long),
    C,
}
type Set = std::collections::BTreeMap<u64, ()>;
#[repr(C)]
struct Four(String, u64, String, u64, String, String, [u64; 5]);
#[repr(C)]
struct Two(String, String, u64, Set, Set);
enum Unknown {
    A(std::mem::ManuallyDrop<Four>),
    B,
    C(std::mem::ManuallyDrop<Two>),
    D,
}
impl Drop for Unknown {
    #[inline(always)]
    fn drop(&mut self) {
        // SAFETY: both payloads are private and stay initialized until
        // this destructor. Only the active payload is released, once.
        match self {
            Self::C(x) => unsafe { std::mem::ManuallyDrop::drop(x) },
            Self::A(x) => unsafe { std::mem::ManuallyDrop::drop(x) },
            _ => {}
        }
    }
}
#[repr(u64)]
enum Choice {
    A,
    B,
}
#[repr(C)]
struct Main {
    which: Choice,
    pad: [u64; 6],
    a: Portion,
    gap: [u64; 17],
    b: Portion,
    tail: [u64; 25],
}
#[repr(C)]
struct Other {
    pad: [u64; 7],
    a: Portion,
    gap: [u64; 17],
    b: Portion,
    tail: [u64; 17],
}
#[repr(C)]
struct Alt {
    pad: [u64; 7],
    a: Portion,
    gap: [u64; 17],
    b: Portion,
    tail: [u64; 16],
}
pub enum Event {
    None,
    One(Single),
    Signal {
        detail: Detail,
        key: u64,
        time: [u32; 3],
        user: Address,
    },
    Many(Vec<Pair>),
    With(Other),
    Opaque(Unknown),
    Also(Alt),
    Last(Main),
    Map(l1_map::L1Map<[u8; 20], Vec<u64>>),
}

const _: () = {
    assert!(size_of::<Event>() == 712);
    assert!(size_of::<Pair>() == 648);
    assert!(size_of::<Prefix>() == 168);
    assert!(size_of::<Detail>() == 144);
    assert!(std::mem::offset_of!(Detail, reason) == 120);
    assert!(std::mem::offset_of!(View, key) == 16);
};
