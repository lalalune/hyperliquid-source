//! Layout of the 608-byte rolling observer, with its owned parts (0x1548bb0, 0x1547530) and the sampler draw 0x1562120. Only the secondary
//! threshold (+0x0) and the weighting byte (+0x25c) are modelled; the bodies are placeholders.
use node115_base::daily_liner::DailyLiner;
use std::{collections::VecDeque, hint::black_box, panic::Location};
const REST: usize = 604 - 152 - 2 * size_of::<Option<DailyLiner>>();
#[repr(C)]
pub struct Observer {
    pub secondary: Option<f64>,
    last_window: Option<(u64, u64)>,
    name: String,
    recent: VecDeque<f64>,
    pending: Vec<f64>,
    window: [u64; 4],
    daily_stream: Option<DailyLiner>,
    interval_stream: Option<DailyLiner>,
    rest: [u8; REST],
    pub weighted: bool,
    mode: bool,
}
const _: () = assert!(size_of::<Observer>() == 608 && std::mem::offset_of!(Observer, weighted) == 0x25c);
impl Observer {
    #[inline(never)]
    pub fn new(mode: bool, threshold: f64, name: &str) -> Self {
        let name = name.to_owned();
        Self {
            secondary: None, last_window: None, name, recent: VecDeque::new(), pending: Vec::new(), window: [0; 4], daily_stream: None,
            interval_stream: None, rest: black_box([threshold as u8; REST]), weighted: false, mode,
        }
    }
    #[inline(never)]
    #[track_caller]
    pub fn update(&mut self, n: u64, seconds: f64) { black_box((&mut self.rest, n, seconds, self.mode, Location::caller())); }
    #[inline]
    pub fn with_sampling(mut self) -> Self { self.weighted = true; self }
    #[inline]
    pub fn with_secondary(mut self, secondary: f64) -> Self { self.secondary = Some(secondary); self }
    #[inline]
    pub fn sampled(mut self, secondary: f64) -> Self { self.secondary = Some(secondary); self.weighted = true; self }
}
#[inline(never)]
pub fn draw(n: usize) -> bool { if n == 0 { panic!("draw of zero") } black_box(n) == 1 }
