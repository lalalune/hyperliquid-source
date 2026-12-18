#![forbid(unsafe_code)]
use std::{
    borrow::Cow,
    collections::{BTreeMap, VecDeque},
    sync::OnceLock,
    time::Duration,
};
type Map = BTreeMap<u64, String>;
pub fn map(map: &mut Map, mut peer: Map, key: u64, value: String) -> Vec<String> {
    map.insert(key, value);
    map.remove(&key);
    map.append(&mut peer);
    let part = map.split_off(&key);
    let mut v = Vec::new();
    v.extend(map.range(..key).map(|(_, v)| v.clone()));
    v.extend(map.range_mut(key..).rev().map(|(_, v)| v.clone()));
    v.extend(part.into_values().rev());
    v.extend(map.extract_if(.., |_, v| v.is_empty()).map(|(_, v)| v));
    map.pop_first();
    map.pop_last();
    v
}
pub fn q(q: &mut VecDeque<String>, x: usize, y: usize, v: String) {
    q.insert(x, v);
    q.remove(y);
    q.rotate_left(x);
    q.rotate_right(y);
    q.resize(x, String::new());
    q.drain(x..y).for_each(drop);
    q.make_contiguous();
    q.shrink_to_fit();
}
pub fn strings(mut x: Cow<'_, str>, a: &[&str], n: usize) -> String {
    x.to_mut().push_str(&a.join("-"));
    x.to_mut().push_str(&a.concat());
    x.to_mut().push_str(&a[n].repeat(n));
    let _ = x.split_at(n);
    x.into_owned()
}
pub fn numbers(i: i32, n: u32, x: f64, t: Duration) -> Duration {
    std::hint::black_box((i.pow(n), n.pow(n), x.clamp(i as f64, n as f64)));
    t + t * n
}
pub fn fold(s: &[usize], n: usize) -> Vec<(usize, usize)> {
    let mut it = s.iter().copied().enumerate();
    std::hint::black_box(it.nth(n));
    std::hint::black_box(it.next());
    std::hint::black_box(it.clone().fold(0, |a, (i, j)| a + i + j));
    std::hint::black_box(
        it.clone()
            .try_fold(0, |a, (i, j)| usize::checked_add(a, i + j)),
    );
    it.collect()
}
pub async fn once(lock: &OnceLock<usize>) -> usize {
    std::future::ready(*lock.get_or_init(|| 1)).await
}
pub fn thread(n: usize) {
    let _ = std::thread::spawn(move || n).join();
    let mut a = std::env::args();
    let _ = a.next();
    let _ = std::io::Read::read_to_end(&mut std::io::empty().take(n as u64), &mut Vec::new());
}
use std::io::Read;
pub fn visit(map: &mut Map, q: &mut VecDeque<String>, n: usize, x: f64) -> Option<Duration> {
    let mut i = map.iter();
    std::hint::black_box((i.next(), i.next_back()));
    let mut i = map.iter_mut();
    std::hint::black_box((i.next(), i.next_back()));
    let mut i = map.range_mut(..);
    std::hint::black_box((i.next(), i.next_back()));
    let mut i = map.range(..);
    std::hint::black_box((i.next(), i.next_back()));
    std::hint::black_box(q.split_off(n));
    std::hint::black_box(q.range_mut(..n));
    std::hint::black_box(q.range(..n));
    q.truncate(n);
    let t = Duration::from_secs_f64(x);
    std::hint::black_box((
        Duration::from_secs_f32(x as f32),
        t.mul_f64(x),
        t.div_f64(x),
    ));
    t.checked_add(t)
}
pub fn once_value(lock: &OnceLock<usize>, s: &str) {
    let _ = lock.set(1);
    std::env::set_var(s, s);
    std::hint::black_box(std::array::from_fn::<_, 32, _>(|i| i + 1));
    std::hint::black_box([0; 32].map(|n| n + 1));
}
pub fn math(n: i64, m: u64, p: u32) {
    std::hint::black_box((
        n.abs(),
        n.pow(p),
        n.ilog2(),
        n.ilog10(),
        m.pow(p),
        m.ilog2(),
        m.ilog10(),
        m.next_power_of_two(),
    ));
    std::hint::black_box(((n as i32).abs(), (m as usize).next_power_of_two()));
}
pub fn same(a: &VecDeque<[u64; 4]>, b: &VecDeque<[u64; 4]>) -> bool {
    a == b
}
pub fn clone_pair(a: &[String; 2], b: &OnceLock<String>) -> ([String; 2], OnceLock<String>) {
    (a.clone(), b.clone())
}
pub fn exponent(n: u128, p: u32) -> u128 {
    n.pow(p)
}
pub fn split(slice: &[u8]) -> Option<std::io::Result<Vec<u8>>> {
    std::io::BufRead::split(slice, 0).next()
}
