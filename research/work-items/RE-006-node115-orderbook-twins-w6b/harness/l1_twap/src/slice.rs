//! Spot TWAP slice reply copies (`0x5a124d0` and `0x5a12b50`). MIT.
use crate::qtys::{Max, Sz};
use crate::tracker::*;
use base::Reject;

#[derive(Debug)]
#[repr(u16)]
pub enum Fault {
    First = 0,
    Rejected(Reject) = 200,
    NoDex = 342,
    Boxed(Box<dyn std::fmt::Debug + Send>) = 61,
    Name(String) = 70,
    Names(Vec<String>) = 80,
    Pair(String, String) = 90,
    Table(std::collections::BTreeMap<u64, String>) = 100,
    Shared(std::sync::Arc<String>) = 110,
    Misc([u128; 6]) = 417,
}
const _: [(); 0x70] = [(); size_of::<Fault>()];

#[inline(never)]
pub fn describe(e: &Fault, kind: u32) -> String {
    match e {
        Fault::Misc(x) => format!("{:?}{}", x, kind),
        Fault::NoDex => String::new(),
        _ => format!("{}", kind),
    }
}

#[inline(never)]
pub fn log(e: &Fault, kind: u32) -> usize {
    describe(e, kind | 1).len()
}

#[repr(C)]
pub struct Fill<const A: usize> {
    pub head: [u64; A],
    pub key: u64,
    pub sz: u64,
    pub max: u64,
    pub tail: [u64; 3],
}
const _: () = assert!(size_of::<Fill<75>>() == 0x288);

#[inline]
fn summary<const A: usize>(fills: &[Fill<A>]) -> Option<(u64, u64)> {
    let sum = fills.iter().map(|f| (f.key, f.sz, f.max)).try_fold(None, |sum, (k, s, m)| match sum {
        None => Some(Some((k, m, s))),
        Some((key, max, sz)) => {
            let sz = Sz::add(sz, s);
            let max = Max::add(max, m);
            if k != key {
                return None;
            }
            Some(Some((key, max, sz)))
        }
    })?;
    sum.filter(|(_, max, sz)| sz <= max)
        .filter(|(_, max, sz)| (1..=*max).contains(sz))
        .map(|(_, max, sz)| (sz, max))
}

#[inline]
fn ends(r: &Reject) -> bool {
    use Reject::*;
    match r {
        A0 | A3 | A4 | A5 | A6 | A7 | A9 | A18 | A19 | A20 | A21 | A22 | A23 | A24 | A25 | A26 => true,
        A1 | Text(_) | A8 | A10 | A11 | A12 | A13 | A14 | A15 | A16 | A17 => false,
    }
}

#[inline(never)]
pub fn remove_spot(t: &mut Tracker<SpotRunning, SpotTrigger>, user: &User, id: u64) -> Result<(SpotRunning, u64), Fault> {
    if let Some(run) = t.take(*user, id) {
        return Ok((run, id));
    }
    if t.unwait(user, id).is_some() {
        return Err(Fault::First);
    }
    Err(Fault::Rejected(Reject::Text(id.to_string())))
}

macro_rules! slice_spot_body {
    ($ty:ident, $name:ident, $adv:ident) => {
        #[inline(never)]
        pub fn $name(
            t: &mut Tracker<SpotRunning, SpotTrigger>,
            user: &User,
            id: u64,
            reply: &Result<Vec<Fill<75>>, Fault>,
            state: &$ty,
            events: &mut Vec<Event<88>>,
        ) {
            let Some(order) = t.live.entry(*user).or_default().get_mut(&id) else {
                return;
            };
            let text = match reply {
                Ok(fills) => {
                    let (sz, max) = summary(fills).unwrap_or_default();
                    order.executed_sz = Sz::add(order.executed_sz, sz);
                    order.executed_ntl = Max::add(order.executed_ntl, max);
                    None
                }
                Err(Fault::Rejected(r)) => {
                    let mut s = None;
                    if ends(r) {
                        s.get_or_insert_with(|| r.to_string());
                    }
                    s
                }
                Err(e) => Some(describe(e, 0)),
            };
            let Some(text) = text else {
                return $adv(t, user, id, state, events);
            };
            events.push(Event::Twap(Row {
                user: *user,
                time: state.time,
                record: running_spot(order, &state.spot),
                status: Status::Text(text),
                id,
            }));
            if let Err(e) = remove_spot(t, user, id) {
                drop(e);
            }
        }
    };
}

slice_spot_body!(Wide, slice_spot_wide, advance_spot_wide);
slice_spot_body!(State, slice_spot, advance_spot);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::l1_map::L1Map;
    use crate::time::Time;
    use std::collections::BinaryHeap;

    fn mk_running(user: User) -> SpotRunning {
        SpotRunning {
            user,
            spec: SpotSpec(Spec {
                asset: 0,
                sz: 100,
                seconds: 60.0,
                limit_px: 0,
                reduce_only: false,
                randomize: false,
                is_buy: true,
            }),
            time: 1,
            due: Time::default(),
            executed_sz: 0,
            executed_ntl: 0,
            slices: 1,
        }
    }

    #[test]
    fn fills_accumulate_and_advance() {
        let user = [7u8; 20];
        let mut tracker = Tracker {
            queue: BinaryHeap::new(),
            live: L1Map::default(),
            waiting: L1Map::default(),
        };
        tracker.live.entry(user).or_default().insert(42, mk_running(user));
        let state = State {
            words: [0; 9],
            next_id: 1,
            rest: [0; 2],
            time: Time::default(),
            pad: [0; 4],
            spot: SpotMeta([0; 11]),
            more: [0; 219],
        };
        let fills = vec![
            Fill { head: [0; 75], key: 9, sz: 10, max: 50, tail: [0; 3] },
            Fill { head: [0; 75], key: 9, sz: 15, max: 50, tail: [0; 3] },
        ];
        let mut events = Vec::new();
        slice_spot(&mut tracker, &user, 42, &Ok(fills), &state, &mut events);
        let ord = tracker.live.get(&user).and_then(|m| m.get(&42)).unwrap();
        assert_eq!(ord.executed_sz, 25);
        assert_eq!(ord.executed_ntl, 100);
        assert_eq!(ord.slices, 2);
        assert_eq!(events.len(), 1);
    }

    #[test]
    fn terminal_rejection_removes_order() {
        let user = [8u8; 20];
        let mut tracker = Tracker {
            queue: BinaryHeap::new(),
            live: L1Map::default(),
            waiting: L1Map::default(),
        };
        tracker.live.entry(user).or_default().insert(99, mk_running(user));
        let wide = Wide {
            words: [0; 9],
            next_id: 1,
            rest: [0; 2],
            time: Time::default(),
            pad: [0; 4],
            spot: SpotMeta([0; 11]),
            more: [0; 585],
        };
        let mut events = Vec::new();
        slice_spot_wide(&mut tracker, &user, 99, &Err(Fault::Rejected(Reject::A0)), &wide, &mut events);
        assert!(tracker.live.get(&user).is_none());
        assert_eq!(events.len(), 1);
    }
}
