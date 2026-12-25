#[repr(u8)]
pub enum Status {
    Continue = 0,
    Underflow = 44,
}
extern crate ruint as primitives;
use primitives::aliases::U256;
#[allow(dead_code)]
mod signed {
    use crate::U256;
    include!("sign.rs");
}
#[repr(C)]
pub struct State {
    prefix: [usize; 4],
    stack: Vec<U256>,
}
fn apply<const GT: bool>(s: &mut State) -> Status {
    let v = &mut s.stack;
    if v.len() < 2 {
        std::hint::cold_path();
        return Status::Underflow;
    }
    #[cfg(split)]
    let a = {
        let (top, tail) = v.split_last().unwrap();
        let a = *top;
        v.truncate(tail.len());
        a
    };
    #[cfg(not(split))]
    let a = v.pop().unwrap();
    let b = v.last_mut().unwrap();
    let c = signed::i256_cmp(&a, b);
    *b = U256::from(if GT { c.is_gt() } else { c.is_lt() });
    Status::Continue
}
#[no_mangle]
pub fn slt(s: &mut State) -> Status {
    apply::<false>(s)
}
#[no_mangle]
pub fn sgt(s: &mut State) -> Status {
    apply::<true>(s)
}

#[test]
fn boundaries() {
    let words = [
        U256::ZERO,
        U256::from(1),
        U256::from(u64::MAX),
        U256::from(1) << 64,
        (U256::from(1) << 255) - U256::from(1),
        U256::from(1) << 255,
        U256::MAX,
    ];
    for (gt, handler) in [(false, slt as fn(&mut State) -> Status), (true, sgt)] {
        let mut s = State {
            prefix: [0; 4],
            stack: vec![],
        };
        for n in 0..2 {
            assert_eq!(handler(&mut s) as u8, 44);
            assert_eq!(s.stack.len(), n);
            s.stack.push(U256::MAX);
        }
        let bias = U256::from(1) << 255;
        for a in words {
            for b in words {
                s.stack = vec![U256::MAX, b, a];
                assert_eq!(handler(&mut s) as u8, 0);
                let expected = if gt {
                    (a ^ bias) > (b ^ bias)
                } else {
                    (a ^ bias) < (b ^ bias)
                };
                assert_eq!(s.stack, [U256::MAX, U256::from(expected)]);
            }
        }
    }
}
