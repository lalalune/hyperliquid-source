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
