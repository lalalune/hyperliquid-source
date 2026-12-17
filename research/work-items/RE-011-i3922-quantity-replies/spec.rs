use std::mem::MaybeUninit;
#[repr(u64)]
// Only the three error discriminants and the 48-byte payload are modeled.
pub enum FailureKind {
    A,
    B,
    C,
}
#[repr(C)]
pub struct Failure {
    pub kind: FailureKind,
    pub first: u64,
    pub second: u64,
    pub rest: [MaybeUninit<u64>; 4],
}
#[repr(C)]
pub struct Fields {
    pub tag: u64,
    pub first: u64,
    pub second: u64,
    pub rest: [MaybeUninit<u64>; 4],
}
#[repr(C)]
pub struct Reply {
    pub on_exit: Option<Notify>,
    pub fields: Fields,
}
pub fn convert_reply(result: Result<u64, Failure>) -> Fields {
    match result {
        Err(f) => Fields {
            tag: f.kind as u64,
            first: f.first,
            second: f.second,
            rest: f.rest,
        },
        Ok(v) => Fields {
            tag: 3,
            first: if cfg!(borrowed) { 0 } else { 1 },
            second: v,
            rest: [MaybeUninit::uninit(); 4],
        },
    }
}
impl MethodResponse {
    pub fn quantity<T>(id: Id, payload: T, limit: usize) -> Self {
        black_box((&id, &payload, limit));
        black_box(Self::quantity::<T> as fn(Id, T, usize) -> Self);
        opaque!();
        if black_box(false) {
            panic!()
        }
        black_box(MethodResponse {
            json: "".into(),
            outcome: Outcome::Success,
            kind: Kind::Call,
            on_close: None,
            extensions: Extensions { map: None },
        })
    }
}
impl Fields {
    pub fn reply(self) -> Reply {
        Reply {
            on_exit: None,
            fields: self,
        }
    }
}
