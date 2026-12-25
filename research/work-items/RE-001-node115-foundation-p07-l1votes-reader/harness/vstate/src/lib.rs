//! Layout stand-ins: Action 0xb0 B, VoteState 0x80 B (NaiveDateTime-like expire at +0x70, flag at +0x7c),
//! VoteOut 0xe0 B with the u64 sort key at +0xd0.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Action {
    pub parts: [String; 7],
    pub n: u64,
}

#[derive(Clone)]
pub enum Voters {
    A(Vec<[u8; 20]>),
    B(Vec<[u8; 20]>),
}

pub struct VoteState {
    pub voters: [Vec<[u8; 20]>; 4],
    pub extra: [u64; 2],
    pub date: i32,
    pub secs: u32,
    pub frac: u32,
    pub flag: bool,
}

impl VoteState {
    #[inline(never)]
    pub fn voters(&self) -> Voters {
        if self.extra[0] == 0 { Voters::A(self.voters[0].clone()) } else { Voters::B(self.voters[1].clone()) }
    }
    pub fn expire_ms(&self) -> u64 {
        let days = (self.date >> 13) as i64;
        let ms = (days * 86400 + self.secs as i64) * 1000 + (self.frac / 1_000_000) as i64;
        ms.max(0) as u64
    }
}

pub struct VoteOut {
    pub voters: Voters,
    pub action: Action,
    pub expire_time: u64,
    pub flag: bool,
}

impl VoteOut {
    pub fn new(a: &Action, s: &VoteState) -> VoteOut {
        VoteOut { expire_time: s.expire_ms(), action: a.clone(), voters: s.voters(), flag: s.flag }
    }
}

/// Sorts reply rows by expire time. Inlined into callers; sort_owned gives this crate its own instance
/// so that, built with shared generics, driftsort_main is exported from here.
#[inline]
pub fn sort_rows(rows: &mut [VoteOut]) {
    rows.sort_by_key(|r| r.expire_time);
}

pub fn sort_owned(mut rows: Vec<VoteOut>) -> Vec<VoteOut> {
    sort_rows(&mut rows);
    rows
}
