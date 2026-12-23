#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(u64)]
pub enum Tag {
    A,
    B,
}

#[repr(C)]
pub struct Payload {
    pub vec: Vec<[u64; 4]>,
    pub other: u64,
    pub bytes: [u8; 20],
}

impl Clone for Payload {
    #[inline]
    fn clone(&self) -> Self {
        Self {
            other: self.other,
            vec: self.vec.clone(),
            bytes: self.bytes,
        }
    }
}

#[repr(C)]
pub struct Record {
    pub head: Tag,
    pub meta: *const (),
    pub words0: u64,
    pub words1: u64,
    pub words2: u64,
    pub words3: u64,
    pub list: Vec<u64>,
    pub pair0: u64,
    pub pair1: u64,
    pub hashes: Option<Payload>,
    pub stamp: u64,
    pub id: u64,
    pub flag: u8,
    pub name: [u8; 16],
    pub suffix: u8,
    pub kind: u8,
    pub value: u64,
    pub small: u16,
}

impl Clone for Record {
    #[inline]
    fn clone(&self) -> Self {
        Self {
            id: self.id,
            head: self.head,
            meta: self.meta,
            flag: self.flag,
            list: self.list.clone(),
            words0: self.words0,
            words1: self.words1,
            words2: self.words2,
            words3: self.words3,
            pair0: self.pair0,
            pair1: self.pair1,
            hashes: self.hashes.clone(),
            kind: self.kind,
            stamp: self.stamp,
            name: self.name,
            suffix: self.suffix,
            small: self.small,
            value: self.value,
        }
    }
}

pub struct Source {
    pub tag: u32,
    pub record: Record,
    pub extra: u64,
}

impl Drop for Record {
    fn drop(&mut self) {
        std::hint::black_box(&mut self.list);
    }
}

pub fn tag_sum(m: &std::collections::BTreeMap<u64, Source>) -> u64 {
    let mut s = 0u64;
    for (k, v) in m.iter() {
        s = s.wrapping_add(*k ^ v.tag as u64 ^ v.extra);
    }
    s
}

macro_rules! users {
    ($($n:ident $c:expr),*) => {$(
        pub fn $n(m: &std::collections::BTreeMap<u64, Source>) -> u64 {
            let mut s = 0u64;
            for (k, v) in m.iter() {
                s = s.wrapping_mul($c).wrapping_add(*k ^ v.extra);
            }
            s
        }
    )*
    pub fn all_users() -> [fn(&std::collections::BTreeMap<u64, Source>) -> u64; 12] { [$($n),*] }
    };
}
users!(u1 3, u2 5, u3 7, u4 11, u5 13, u6 17, u7 19, u8 23, u9 29, u10 31, u11 37, u12 41);
