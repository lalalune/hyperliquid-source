use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

pub enum Cell {
    A([u64; 5]),
    B(u8),
    C(u64),
    D(u64),
    E(String),
}

pub enum Opt2 {
    N,
    M,
    S(String),
}

pub enum Col {
    C0(Vec<Cell>),
    C1(Vec<Option<String>>),
    C2([u64; 7]),
    C3(Vec<u64>),
    C4(Option<String>),
    C5(Option<String>),
    C6(u8, u32, [u64; 6]),
    C7([u64; 7]),
    C8([u64; 7]),
    C9([u64; 7]),
    C10([u64; 7]),
    C11([u64; 7]),
    C12(Vec<String>),
    C13([u64; 7]),
    C14([u64; 7]),
    C15(String),
    C16([u64; 7]),
    C17([u64; 7]),
    C18([u64; 7]),
    C19([u64; 7]),
}

static DROP: unsafe fn(*mut Col) = core::ptr::drop_in_place::<Col>;

fn main() {
    let n: usize = black_box(3);
    let mut c = match n {
        0 => Col::C0(vec![Cell::E("x".into()), Cell::A([1; 5]), Cell::B(1u8), Cell::C(1), Cell::D(1)]),
        1 => Col::C1(vec![Some("a".into()), None]),
        3 => Col::C3(vec![1]),
        4 => Col::C4(Some("a".into())),
        5 => Col::C5(None),
        12 => Col::C12(vec!["a".into()]),
        15 => Col::C15("a".into()),
        _ => Col::C2([n as u64; 7]),
    };
    println!("{} {}", std::mem::size_of::<Col>(), std::mem::size_of::<Cell>());
    unsafe { black_box(DROP)(&mut c) };
    std::mem::forget(c);
}
