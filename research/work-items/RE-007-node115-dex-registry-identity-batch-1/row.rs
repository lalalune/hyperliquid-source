#![allow(dead_code)]
use report::annotation::Annotation;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
#[cfg(wide)]
type Value = Annotation;
#[cfg(not(wide))]
type Value = String;
type Map<T> = BTreeMap<u64, T>;
#[repr(C)]
struct Perp {
    prefix: [usize; 60],
    map: Option<Map<Annotation>>,
}
#[repr(C)]
struct House {
    names: Vec<(String, u64)>,
    pad: [usize; 7],
    pdi: usize,
    tail: [usize; 151],
}
#[repr(C)]
struct View {
    p: [u8; 0x1330],
    houses: Vec<House>,
    q: [u8; 0x32e8],
    perps: Vec<Perp>,
    more: std::cell::Cell<usize>,
}
#[repr(u64)]
enum Cursor<'a> {
    State0(&'a Map<Annotation>, [usize; 9]),
    State1(&'a Map<Annotation>),
    State2(&'a Map<Annotation>),
    Empty,
}

#[repr(C)]
struct Rows<'a> {
    front: Cursor<'a>,
    back: Cursor<'a>,
    perps: std::slice::Iter<'a, Perp>,
    houses: std::slice::Iter<'a, House>,
    pos: usize,
    len: usize,
    token: &'a (),
}
enum Store<T> {
    Small(VecDeque<(String, T)>),
    Large(BTreeMap<String, T>),
}
#[inline(never)]
fn collect(r: Rows) -> Vec<(String, Value)> {
    let mut v = vec![];
    let r = black_box(r);
    for (p, h) in r.perps.zip(r.houses).take(r.len).skip(r.pos) {
        if let Some(m) = &p.map {
            for (k, a) in m {
                v.push((
                    dex_registry::scan::annotation_label(
                        *k,
                        dex_registry::registry::Pdi(h.pdi),
                        &h.names,
                    )
                    .to_owned(),
                    value(a),
                ))
            }
        }
    }
    v
}
#[inline(never)]
fn dedup(v: &mut Vec<(String, Value)>) {
    dex_registry::scan::dedup_labels(v)
}
#[inline(never)]
fn tree(it: std::vec::IntoIter<(String, Value)>) -> BTreeMap<String, Value> {
    it.collect()
}
#[inline(never)]
fn read(q: &View) -> Store<Value> {
    if q.perps.len() != q.houses.len() {
        report::report(5)
    }
    let front = Cursor::Empty;
    let back = Cursor::Empty;
    let token = ();
    let perps = q.perps.iter();
    let houses = q.houses.iter();
    let len = q.perps.len().min(q.houses.len());
    let mut v = collect(Rows {
        front,
        back,
        perps,
        houses,
        pos: 0,
        len,
        token: &token,
    });
    sort(&mut v, &token);
    dedup(&mut v);
    std::mem::ManuallyDrop::into_inner(std::mem::ManuallyDrop::new(build(v)))
}
fn main() {
    black_box((
        read as *const (),
        small as *const (),
        VecDeque::<(String, Value)>::shrink_to as *const (),
    ));
}

#[inline]
fn build(v: Vec<(String, Value)>) -> Store<Value> {
    if v.len() > 64 {
        Store::Large(tree(v.into_iter()))
    } else {
        let mut d = VecDeque::from(v);
        d.shrink_to_fit();
        Store::Small(d)
    }
}

#[inline(never)]
fn small(v: &mut [(String, Value)], start: usize, token: &&()) {
    black_box(token);
    for i in start..v.len() {
        let mut j = i;
        while j > 0 && v[j].0 < v[j - 1].0 {
            v.swap(j, j - 1);
            j -= 1
        }
    }
}

#[inline]
fn sort(v: &mut [(String, Value)], token: &()) {
    let cmp = token;
    if v.len() < 2 {
        return;
    }
    {
        std::hint::cold_path();
        if v.len() <= 20 {
            small(v, 1, &cmp)
        } else {
            report::sort_large(v, &cmp)
        }
    }
}

#[cfg(wide)]
fn value(a: &Annotation) -> Value {
    a.clone()
}
#[cfg(not(wide))]
fn value(a: &Annotation) -> Value {
    a.0.clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn projections() {
        assert_eq!(size_of::<Perp>(), 0x200);
        assert_eq!(size_of::<House>(), 0x510);
        assert_eq!(offset_of!(House, pdi), 0x50);
        assert_eq!(size_of::<Rows>(), 232);
        assert_eq!(
            size_of::<(String, Value)>(),
            if cfg!(wide) { 96 } else { 48 }
        );
    }

    fn view(n: usize) -> View {
        let names = (0..n).rev().map(|k| (format!("{k:03}"), 0)).collect();
        let data = (0..n as u64)
            .map(|k| (k, Annotation(k.to_string(), None, vec![])))
            .collect();
        View {
            p: [0; 0x1330],
            q: [0; 0x32e8],
            houses: vec![House {
                names,
                pad: [0; 7],
                pdi: 0,
                tail: [0; 151],
            }],
            perps: vec![Perp {
                prefix: [0; 60],
                map: Some(data),
            }],
            more: std::cell::Cell::new(0),
        }
    }

    #[test]
    fn sort_and_storage_thresholds() {
        for n in [0, 1, 2, 20, 21, 64, 65] {
            let labels: Vec<_> = match read(&view(n)) {
                Store::Small(v) => {
                    assert!(n <= 64);
                    v.into_iter().map(|r| r.0).collect()
                }
                Store::Large(v) => {
                    assert!(n > 64);
                    v.into_keys().collect()
                }
            };
            assert_eq!(
                labels,
                (0..n).map(|i| format!("{i:03}")).collect::<Vec<_>>()
            );
        }
        let mut input = view(65);
        input.houses[0].names[0].0 = "000".to_owned();
        assert!(matches!(read(&input), Store::Small(v) if v.len()==64));
    }

    #[test]
    fn missing_names_are_rows_and_shorter_side_wins() {
        let mut input = view(2);
        input.houses[0].pdi = 1;
        let Store::Small(rows) = read(&input) else {
            panic!()
        };
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0],
            (String::new(), value(&Annotation("1".into(), None, vec![])))
        );
        input.houses.clear();
        assert!(matches!(read(&input),Store::Small(rows) if rows.is_empty()));
    }
}
