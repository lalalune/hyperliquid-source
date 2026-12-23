//! Entry is a 16-byte Clone (not Copy) value, so each Vec is cloned element by element.

#[derive(Clone, Default)]
pub struct Entry(pub u64, pub u64);

pub struct State {
    pub pad: [u64; 9],
    pub a: [Vec<Entry>; 3],
    pub b: [Vec<Entry>; 3],
}

#[inline(never)]
pub fn c0(s: &State) -> usize {
    let x = s.a.clone();
    let n = x[0].len() + x[1].len() * 2 + x[2].len();
    std::hint::black_box(x);
    n
}

#[inline(never)]
pub fn c1(s: &State) -> usize {
    let x = s.b.clone();
    let n = x[0].len() + x[1].len() * 3 + x[2].len();
    std::hint::black_box(x);
    n
}

#[inline(never)]
pub fn c2(s: &State) -> usize {
    let x = s.a.clone();
    let n = x[0].len() + x[1].len() * 4 + x[2].len();
    std::hint::black_box(x);
    n
}

#[inline(never)]
pub fn c3(s: &State) -> usize {
    let x = s.b.clone();
    let n = x[0].len() + x[1].len() * 5 + x[2].len();
    std::hint::black_box(x);
    n
}

#[inline(never)]
pub fn c4(s: &State) -> usize {
    let x = s.a.clone();
    let n = x[0].len() + x[1].len() * 6 + x[2].len();
    std::hint::black_box(x);
    n
}

pub fn anchor() -> usize {
    let s = std::hint::black_box(State {
        pad: [0; 9],
        a: [vec![Entry(1, 2)], vec![], vec![Entry(3, 4); 5]],
        b: Default::default(),
    });
    c0(&s) + c1(&s) + c2(&s) + c3(&s) + c4(&s)
}
