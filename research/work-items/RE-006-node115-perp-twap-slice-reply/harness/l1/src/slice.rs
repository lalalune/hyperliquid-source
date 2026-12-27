//! The reply to one slice of a TWAP: `slice_wide` is 0x5a11d90 and `slice_perp` is 0x5a131d0. `slice_spot` is not claimed here;
//! it is the form matched as 0x2d301b0 in RE-001-i3906-foundation-dec24-wave25 and stays as a user of the map code. MIT.
use crate::{time::*, tracker::*};
use crate::{dex_registry::clearinghouses::Dexes, qtys::{Max, Sz}};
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
/// Text of any other error, 0x25f77a0.
#[inline(never)]
pub fn describe(e: &Fault, kind: u32) -> String {
    match e { Fault::Misc(x) => format!("{:?}{}", x, kind), Fault::NoDex => String::new(), _ => format!("{}", kind) }
}
#[repr(C)]
pub struct Fill<const A: usize> { pub head: [u64; A], pub key: u64, pub sz: u64, pub max: u64, pub tail: [u64; 3] }
const _: () = assert!(size_of::<Fill<75>>() == 0x288 && size_of::<Fill<73>>() == 0x278);

/// Filled size and its limit over all fills of one order. Nothing when the fills name different orders or the sums are
/// not a size between one and the limit.
#[inline]
fn summary<const A: usize>(fills: &[Fill<A>]) -> Option<(u64, u64)> {
    let sum = fills.iter().map(|f| (f.key, f.sz, f.max)).try_fold(None, |sum, (k, s, m)| match sum {
        None => Some(Some((k, m, s))),
        Some((key, max, sz)) => {
            let sz = Sz::add(sz, s);
            let max = Max::add(max, m);
            if k != key { return None }
            Some(Some((key, max, sz)))
        }
    })?;
    sum.filter(|(_, max, sz)| sz <= max).filter(|(_, max, sz)| (1..=*max).contains(sz)).map(|(_, max, sz)| (sz, max))
}
/// Another caller, so that the kind stays an argument.
#[inline(never)]
pub fn log(e: &Fault, kind: u32) -> usize { describe(e, kind | 1).len() }
/// Reasons that do not end the order.
#[inline]
fn ends(r: &Reject) -> bool {
    use Reject::*;
    match r {
        A0 | A3 | A4 | A5 | A6 | A7 | A9 | A18 | A19 | A20 | A21 | A22 | A23 | A24 | A25 | A26 => true,
        A1 | Text(_) | A8 | A10 | A11 | A12 | A13 | A14 | A15 | A16 | A17 => false,
    }
}

pub struct Dex(pub Meta, pub [u64; 151]);
const _: [(); 0x510] = [(); size_of::<Dex>()];
#[repr(C)]
pub struct Full { pub state: State }

macro_rules! slice { ($ty:ident, $name:ident, $remove:ident, $run:ident, $trig:ident, $n:literal, $a:literal, $rec:ident, $adv:ident, |$state:ident, $order:ident| $view:expr) => {
    slice!(@body $ty, $name, $remove, $run, $trig, $n, $a, $rec, $adv, |$state, $order| $view);
    #[inline(never)]
    pub fn $remove(t: &mut Tracker<$run, $trig>, user: &User, id: u64) -> Result<($run, u64), Fault> {
        if let Some(run) = t.take(*user, id) { return Ok((run, id)) }
        if t.unwait(user, id).is_some() { return Err(Fault::First) }
        Err(Fault::Rejected(Reject::Text(id.to_string())))
    }
};
(@body $ty:ident, $name:ident, $remove:ident, $run:ident, $trig:ident, $n:literal, $a:literal, $rec:ident, $adv:ident, |$state:ident, $order:ident| $view:expr) => {
    #[inline(never)]
    pub fn $name(t: &mut Tracker<$run, $trig>, user: &User, id: u64, reply: &Result<Vec<Fill<$a>>, Fault>, $state: &$ty, events: &mut Vec<Event<$n>>) {
        let Some($order) = t.live.entry(*user).or_default().get_mut(&id) else { return };
        let text = match reply {
            Ok(fills) => { let (sz, max) = summary(fills).unwrap_or_default();
                $order.executed_sz = Sz::add($order.executed_sz, sz);
                $order.executed_ntl = Max::add($order.executed_ntl, max); None }
            Err(Fault::Rejected(r)) => { let mut s = None; if ends(r) { s.get_or_insert_with(|| r.to_string()); } s }
            Err(e) => Some(describe(e, 0)),
        };
        let Some(text) = text else { return $adv(t, user, id, $state, events) };
        events.push(Event::Twap(Row { user: *user, time: $state.time, record: $rec($order, $view), status: Status::Text(text), id }));
        if let Err(e) = $remove(t, user, id) { drop(e) }
    }
} }
slice!(@body Wide, slice_wide, remove_perp, Running, Trigger, 86, 73, running_record, advance_wide, |state, order| &state.dexes.of(order.spec.asset).0);
slice!(State, slice_perp, remove_perp, Running, Trigger, 86, 73, running_record, advance_perp, |state, order| &state.dexes.of(order.spec.asset).0);
slice!(State, slice_spot, remove_spot, SpotRunning, SpotTrigger, 88, 75, running_spot, advance_spot, |state, order| &state.spot);

