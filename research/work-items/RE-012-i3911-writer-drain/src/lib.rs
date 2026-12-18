// Local copy of RE-012-i3911-delay-table with private build for a direct call.
use std::collections::{BTreeMap, VecDeque, hash_map::IntoIter};
pub struct Delay {
    pub count: u64,
    pub total: f64,
    pub max: f64,
}
use location::Location;
#[derive(Clone, Copy)]
pub enum Site {
    Caller(Location),
    Named(&'static str),
}
impl Site {
    fn render(self) -> String {
        match self {
            Site::Named(x) => x.to_string(),
            Site::Caller(loc) => loc.key(),
        }
    }
}

pub enum Table {
    Small(VecDeque<(String, Delay)>),
    Large(BTreeMap<String, Delay>),
}
type Row = (String, Delay);
#[inline(never)]
fn build(input: IntoIter<Site, Delay>) -> Table {
    gather(input.map(|(s, d)| (s.render(), d)))
}
#[inline(always)]
fn gather(input: impl Iterator<Item = Row>) -> Table {
    let mut rows: Vec<_> = input.collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    rows.dedup_by(
        #[inline(always)]
        |a, b| {
            if a.0 == b.0 {
                std::mem::swap(a, b);
                true
            } else {
                false
            }
        },
    );
    finish(rows)
}
#[inline(always)]
fn finish(rows: Vec<Row>) -> Table {
    if rows.len() > 64 {
        Table::Large(rows.into_iter().collect())
    } else {
        let mut q = VecDeque::from(rows);
        q.shrink_to_fit();
        Table::Small(q)
    }
}

// Keep the table return ABI without exporting its address to the binary crate.
#[inline(never)]
pub fn retain() {
    std::hint::black_box(build as *const ());
    std::hint::black_box(release as *const ());
    std::hint::black_box(release_err as *const ());
    std::hint::black_box(drain as *const ());
}

use location::*;
type Map =
    std::collections::HashMap<Site, Delay, std::hash::BuildHasherDefault<std::hash::DefaultHasher>>;
pub struct State {
    pub liner: Liner,
    pub map: Map,
    pub gate: [u64; 4],
}
#[repr(C)]
pub struct Event(Stamp, Table);
#[inline(never)]
fn write(w: &mut Writer, time: &Stamp, e: &Event) {
    assert!(std::hint::black_box(true));
    std::hint::black_box((w, time, e));
}
#[inline(never)]
pub fn drain(state: &mut State) {
    if !tick(&mut state.gate, &now()) || state.map.is_empty() {
        return;
    }
    {
        let table = build(std::mem::take(&mut state.map).into_iter());
        let t = now();
        let event = Event(t, table);
        report(&mut state.liner, &t, &event);
    }
}
#[inline(always)]
fn report(l: &mut Liner, t: &Stamp, event: &Event) {
    let t = *t;
    let next = rotate(l, &{ t });
    if let Some(w) = select(l, next) {
        {
            let p = Pending(w, t);
            write(p.0, &p.1, event);
        }
        l.last = t;
        if l.extra != 0 && ENABLED.load(std::sync::atomic::Ordering::Relaxed) {
            if let Some(w) = l.stream.as_mut() {
                use std::io::Write;
                if let Err(e) = writer(&mut w.0).flush() {
                    drop(e);
                }
            }
        }
    }
}

struct Pending<'a>(&'a mut Writer, Stamp);
#[inline(never)]
pub fn release(w: Writer) {
    drop(w);
}

#[inline(never)]
pub fn release_err(e: std::io::Error) {
    std::hint::black_box(&e as &dyn std::fmt::Debug);
    drop(e);
}

#[inline(always)]
fn select(
    l: &mut Liner,
    next: Option<(std::num::NonZeroI32, Option<u8>, String)>,
) -> Option<&mut Writer> {
    let w = l.stream.as_mut()?;
    if let Some((d, h, path)) = next {
        *w = open(path);
        l.day = d;
        l.hour = h;
    }
    Some(w)
}
#[inline(never)]
fn writer(w: &mut inner::Liner) -> &mut std::io::BufWriter<std::fs::File> {
    w.writer()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};
    use std::num::NonZeroI32;

    #[test]
    fn drain_operands() {
        assert_eq!(offset_of!(State, map), 0xb0);
        assert_eq!(offset_of!(State, gate), 0xd0);
        assert_eq!(offset_of!(Liner, stream), 0x48);
        assert_eq!(offset_of!(Liner, day), 0x98);
        assert_eq!(offset_of!(Liner, last), 0x9c);
        assert_eq!(offset_of!(Liner, hour), 0xa8);
        assert_eq!(offset_of!(Liner, extra), 0xaa);
        assert_eq!(size_of::<Writer>(), 80);
        assert_eq!(size_of::<(Site, Delay)>(), 48);
        assert_eq!(offset_of!(Event, 1), 16);
    }

    #[test]
    fn absent_stream_discards_rotation_without_opening() {
        let mut l = Liner {
            stream: None,
            dir: String::new(),
            guard: (String::new(), [0; 3]),
            day: NonZeroI32::MIN,
            last: now(),
            hour: None,
            extra: 1,
        };
        let next = Some((NonZeroI32::MAX, Some(23), "unused".to_owned()));
        assert!(select(&mut l, next).is_none());
        assert_eq!((l.day, l.hour), (NonZeroI32::MIN, None));
    }
}
