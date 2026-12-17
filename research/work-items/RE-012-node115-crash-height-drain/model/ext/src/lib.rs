use std::hint::black_box;
pub struct Timer { pub pad: [u64; 4], pub on: bool }
pub struct State { pub pad: [u64; 0x26], pub timer: Timer }
pub enum Key { Static(&'static str), Id(u64, u64) }
impl Key { pub fn len(&self) -> u64 { match self { Key::Static(s) => s.len() as u64, Key::Id(a, _) => *a } } }
#[inline(never)]
#[track_caller]
pub fn timed<S: AsRef<State>>(t: &Timer, s: &S, k: Key, f: bool) -> u64 {
    let s = s.as_ref();
    let g: fn(&Timer, &State, &Key, bool, &'static std::panic::Location<'static>) -> u64 = black_box(|t, s, k, f, l| { if f { panic!("{}", l) } t.pad[0] + s.pad[0] + k.len() });
    g(t, s, &k, f, std::panic::Location::caller())
}
pub struct Sink { pub w: [u64; 8] }
impl Sink {
    #[inline(never)]
    pub fn write<T: serde::Serialize>(&mut self, h: u64, r: &T) {
        let g: fn(&mut [u64; 8], u64, *const ()) = black_box(|w, h, _r| { w[0] = h; if h == 7 { panic!() } });
        g(&mut self.w, h, r as *const T as *const ());
    }
}
impl AsRef<State> for State { fn as_ref(&self) -> &State { self } }
impl State {
    #[inline]
    #[track_caller]
    pub fn read(&self, k: Key) -> u64 { timed(&self.timer, self, k, false) }
}
