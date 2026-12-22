#[repr(u64)]
pub enum Tag {
    A,
    B,
}

#[repr(C)]
pub struct Payload {
    tag: Tag,
    head: [u64; 5],
    first: Vec<u64>,
    extra: [u64; 2],
    second: Option<Vec<[u64; 4]>>,
    tail: [u64; 12],
}

pub enum Value {
    First(Payload, u64),
    Second(Payload),
}

const _: () = {
    assert!(std::mem::offset_of!(Payload, first) == 48);
    assert!(std::mem::offset_of!(Payload, second) == 88);
    assert!(std::mem::size_of::<Payload>() == 208);
    assert!(std::mem::size_of::<Value>() == 216);
    assert!(std::mem::size_of::<Option<Value>>() == 216);
    assert!(std::mem::size_of::<(u64, Value)>() == 224);
};

#[repr(transparent)]
pub struct Spot(pub Value);
