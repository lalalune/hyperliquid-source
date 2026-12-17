#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[path = "err.rs"]
pub mod err;
use err::L1Err;
#[repr(C)]
pub struct State {
    pre: [usize; 18],
    spots: Vec<[usize; 4]>,
    tokens: Vec<[usize; 43]>,
    gap: [usize; 3],
    classes: projection::Classes,
}
pub enum Deploy {
    Register,
    Register2,
    User([usize; 9], usize),
    Genesis([usize; 3], usize),
    Pair([usize; 2]),
    Liquidity([usize; 8], usize),
    Request(usize, [usize; 3]),
    Rename([usize; 3], usize),
    Annotation(Vec<usize>, [usize; 9], usize),
}
#[no_mangle]
pub fn check(m: &State, act: &Deploy) -> Result<(), L1Err> {
    let validate = |t: usize| {
        if t < m.tokens.len() {
            Ok(t)
        } else {
            Err(L1Err::UnknownTokenId)
        }
    };
    let tokens: Vec<usize> = match act {
        Deploy::Register | Deploy::Register2 => return Ok(()),
        Deploy::User(_, k)
        | Deploy::Genesis(_, k)
        | Deploy::Request(k, _)
        | Deploy::Rename(_, k)
        | Deploy::Annotation(_, _, k) => vec![validate(*k)?],
        Deploy::Pair(pair) => pair
            .iter()
            .map(move |&i| validate(i))
            .collect::<Result<_, _>>()?,
        Deploy::Liquidity(_, i) => {
            let id = if *i < usize::MAX / 20 {
                Ok(*i)
            } else {
                Err(L1Err::Huge(*i))
            }?;
            if id >= 10_000 {
                return Err(L1Err::Unknown(id));
            }
            let row = m.spots.get(id).ok_or_else(|| L1Err::Unknown(id))?;
            row[..2].iter().copied().collect()
        }
    };
    for k in tokens {
        if projection::class_token(&m.classes, k) as u8 != 0 {
            return Err(L1Err::Forbidden("action not allowed for outcome deploy"));
        }
    }
    Ok(())
}
fn main() {
    err::anchor();
    std::hint::black_box(check as fn(&State, &Deploy) -> Result<(), L1Err>);
}

#[cfg(test)]
mod tests {
    use super::*;
    fn state() -> State {
        State {
            pre: [0; 18],
            spots: vec![[0, 1, 0, 0]],
            tokens: vec![[0; 43]; 2],
            gap: [0; 3],
            classes: projection::Classes {
                by_token: Default::default(),
                by_index: Default::default(),
                skip: [0; 0x90 - std::mem::size_of::<indexmap::IndexMap<usize, usize>>()],
                skip2: [0; 0x1b8
                    - 0x90
                    - std::mem::size_of::<indexmap::IndexMap<usize, projection::Outcome>>()],
                fixed: Default::default(),
            },
        }
    }
    #[test]
    fn layout() {
        use std::mem::{offset_of, size_of};
        assert_eq!(offset_of!(State, tokens), 0xa8);
        assert_eq!(offset_of!(State, classes), 0xd8);
        assert_eq!(size_of::<L1Err>(), 112);
        assert_eq!(size_of::<Result<(), L1Err>>(), 112);
    }
    #[test]
    fn direct_tags() {
        let mut m = state();
        for i in [0, 1, 2, usize::MAX] {
            for act in [
                Deploy::User([0; 9], i),
                Deploy::Genesis([0; 3], i),
                Deploy::Request(i, [0; 3]),
                Deploy::Rename([0; 3], i),
                Deploy::Annotation(vec![], [0; 9], i),
            ] {
                if i < 2 {
                    assert!(check(&m, &act).is_ok());
                } else {
                    assert!(matches!(check(&m, &act), Err(L1Err::UnknownTokenId)));
                }
            }
        }
        m.tokens.clear();
        assert!(check(&m, &Deploy::Register).is_ok());
        assert!(check(&m, &Deploy::Register2).is_ok());
        assert!(matches!(
            check(&m, &Deploy::Pair([0, 1])),
            Err(L1Err::UnknownTokenId)
        ));
    }
    #[test]
    fn pair_precedence() {
        let mut m = state();
        assert!(check(&m, &Deploy::Pair([1, 1])).is_ok());
        m.classes.fixed.insert(1);
        for pair in [[2, 3], [1, 2], [usize::MAX, 1]] {
            assert!(matches!(
                check(&m, &Deploy::Pair(pair)),
                Err(L1Err::UnknownTokenId)
            ));
        }
        for pair in [[1, 0], [0, 1]] {
            assert!(matches!(
                check(&m, &Deploy::Pair(pair)),
                Err(L1Err::Forbidden("action not allowed for outcome deploy"))
            ));
        }
    }
    #[test]
    fn liquidity_limits() {
        let mut m = state();
        let act = |i| Deploy::Liquidity([0; 8], i);
        assert!(matches!(check(&m, &act(1)), Err(L1Err::Unknown(1))));
        m.spots.resize(10_001, [0, 1, 0, 0]);
        let limit = 0xccccccccccccccc;
        assert!(check(&m, &act(9_999)).is_ok());
        for i in [10_000, limit - 1] {
            assert!(matches!(check(&m,&act(i)),Err(L1Err::Unknown(k)) if k==i));
        }
        for i in [limit, usize::MAX] {
            assert!(matches!(check(&m, &act(i)), Err(L1Err::Huge(_))));
        }
        m.classes.fixed.insert(1);
        assert!(matches!(check(&m, &act(0)), Err(L1Err::Forbidden(_))));
        m.spots[0] = [0, 0, 1, 1];
        assert!(check(&m, &act(0)).is_ok());
    }
}
