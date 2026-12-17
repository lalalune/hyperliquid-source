// MIT. Model only the fields touched by the two FDEs.
#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(u8)]
pub enum Code {
    Absent = 0,
    Mismatch = 15,
}

#[repr(C)]
pub struct Token {
    head: [u64; 10],
    indices: Vec<usize>,
    rest: [u64; 30],
}
#[repr(C)]
pub struct Ctx {
    slots: Vec<[u64; 4]>,
    tokens: Vec<Token>,
}

type Lookup = Result<u64, Code>;
#[cfg(producer)]
type Side = Lookup;

// Explicit consumer view. The unused value on error is never read.
#[cfg(not(producer))]
#[repr(C)]
pub struct Side {
    tag: u8,
    code: Code,
    value: u64,
}
#[cfg(not(producer))]
impl From<Lookup> for Side {
    fn from(x: Lookup) -> Self {
        match x {
            Err(code) => Self {
                tag: 1,
                code,
                value: 0,
            },
            Ok(value) => Self {
                tag: 0,
                code: Code::Absent,
                value,
            },
        }
    }
}
#[cfg(not(producer))]
impl Side {
    fn get(&self) -> Result<&u64, &Code> {
        if self.tag == 1 {
            Err(&self.code)
        } else {
            Ok(&self.value)
        }
    }
}
#[inline(never)]
pub fn pair(row: &[usize; 18], ctx: &Ctx) -> (Side, Side) {
    let side = |i: usize| {
        let t = ctx.tokens.get(i).unwrap();
        if t.indices.len() != 1 {
            Err(Code::Absent)
        } else {
            Ok(ctx.slots[t.indices[0]][1])
        }
    };
    (side(row[3]).into(), side(row[7]).into())
}
impl From<&Code> for Code {
    fn from(x: &Code) -> Self {
        *x
    }
}
#[cfg(not(producer))]
#[no_mangle]
pub fn common(row: &[usize; 18], ctx: &Ctx) -> Lookup {
    let sides = pair(row, ctx);
    let a = sides.0.get()?;
    let b = sides.1.get()?;
    if a == b {
        Ok(*a)
    } else {
        Err(Code::Mismatch)
    }
}

#[cfg(test)]
#[test]
fn both_sides() {
    let token = |indices| Token {
        head: [0; 10],
        indices,
        rest: [0; 30],
    };
    let ctx = Ctx {
        slots: vec![[0, u64::MAX, 0, 0], [0, 0, 0, 0]],
        tokens: vec![
            token(vec![0]),
            token(vec![1]),
            token(vec![]),
            token(vec![0, 1]),
            token(vec![0]),
        ],
    };
    for (l, r, want) in [
        (0, 4, Ok(u64::MAX)),
        (1, 1, Ok(0)),
        (0, 1, Err(Code::Mismatch)),
        (2, 1, Err(Code::Absent)),
        (0, 3, Err(Code::Absent)),
        (3, 2, Err(Code::Absent)),
    ] {
        let mut row = [0; 18];
        row[3] = l;
        row[7] = r;
        assert_eq!(common(&row, &ctx), want);
    }
}
