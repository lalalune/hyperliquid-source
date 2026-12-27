use crate::ema::TimedEma;
use base::l1_map::L1Map;
use base::{Sample, seconds_since};
use chrono::NaiveDateTime;
use std::collections::BTreeSet;

pub type Address = [u8; 20];

pub struct Round {
    pub users: L1Map<Address, NaiveDateTime>,
    pub at: NaiveDateTime,
    pub id: u32,
}

pub struct Stats {
    pub latest: Option<f64>,
    pub ema: TimedEma,
    pub round: u64,
    pub last: NaiveDateTime,
}

pub struct Line(pub u64, pub f64, pub NaiveDateTime);

pub struct Log {
    pub path: String,
    pub text: String,
    pub words: [u64; 16],
}

pub trait Row {
    fn row(self) -> Line;
}
impl Row for Line {
    fn row(self) -> Line {
        self
    }
}
#[cfg(feature = "model")]
thread_local! {pub static EVENTS: std::cell::RefCell<Vec<(String,u64,f64,NaiveDateTime)>> = Default::default();}
impl Log {
    #[inline(never)]
    pub fn write<T: Row>(&mut self, now: NaiveDateTime, line: T) {
        let line = line.row();
        #[cfg(feature = "model")]
        EVENTS.with(|e| {
            e.borrow_mut()
                .push((self.path.clone(), line.0, line.1, line.2))
        });
        self.words[0] += line.0;
        self.words[1] = line.1.to_bits();
        if line.2 > now {
            self.path.push('x');
        }
    }
}

const LIMIT: f64 = 0.2;

#[inline(never)]
fn log_entry<'a>(entry: base::l1_map::Entry<'a, Address, Log>, user: &Address) -> &'a mut Log {
    entry.or_insert_with(|| Log {
        path: format!("{user:?}"),
        text: String::new(),
        words: [0; 16],
    })
}

#[inline(never)]
pub fn retain(
    rounds: &mut L1Map<u64, Round>,
    now: &NaiveDateTime,
    members: &BTreeSet<Address>,
    start: &NaiveDateTime,
    all: &mut L1Map<Address, Stats>,
    logs: &mut L1Map<Address, Log>,
) {
    base::retain(rounds, |number, round| {
        if (Sample(round.at) + LIMIT).0 > *now {
            return true;
        }
        let mut missing = members.clone();
        let start = start;
        for (user, at) in VoteRows(round.users.iter()) {
            let user = *user;
            let latency = seconds_since(*at, round.at);
            let Some(stats) = all.get_mut(&user) else {
                continue;
            };
            log_entry(logs.entry(user), &user).write(*now, Line(*number, latency, round.at));
            if latency < LIMIT {
                stats.last = stats.last.max(*at);
                stats.ema.observe(latency, round.at, *start);
                missing.remove(&user);
            }
            if *number > stats.round {
                stats.round = *number;
                stats.latest = Some(latency);
            }
        }
        if *now > *start {
            missing.into_iter().for_each(|user| {
                if let Some(stats) = all.get_mut(&user) {
                    stats.ema.observe(2. * LIMIT, round.at, *start);
                }
            });
        }
        false
    });
}

pub struct VoteRows<'a>(base::l1_map::Iter<'a, Address, NaiveDateTime>);
impl<'a> Iterator for VoteRows<'a> {
    type Item = (&'a Address, &'a NaiveDateTime);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            base::l1_map::Iter::Small(items) => items.next().map(|(k, v)| (k, v)),
            base::l1_map::Iter::Large(items) => base::read_tree(items),
        }
    }
}
