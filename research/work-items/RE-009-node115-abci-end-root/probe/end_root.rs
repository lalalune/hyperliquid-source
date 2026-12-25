//! Compile-only projections of the #115 end-of-block root selector.
//! Only the two selector function sections are compared. Calls through the
//! external declarations below stand for separately compiled operations.
#![allow(dead_code)]
use std::{fmt, hint::black_box};
include!("../../RE-009-node115-abci-maintenance-thread/probe/alloc.rs");
use up::*;
#[repr(C)]
// Opaque spans retain only the argument addresses used by the selector.
struct Engine<const N: usize> {
    mode: u32,
    gap: [u8; 28],
    context: [u64; 98],
    log: [u64; 22],
    linked: [u64; 4],
    history: [u64; 4],
    rest: [u8; 0x30],
    state: Box<State<N>>,
    shared: u64,
    maintenance: Clock,
    switch: u8,
    daily_tar: bool,
}
#[derive(Copy, Clone)]
struct Digest([u8; 32]);
#[repr(C)]
// The two owned triples and last word are a layout and drop model.
// Only the bytes of the first buffer feed the linked digest.
struct Saved {
    bytes: Vec<u8>,
    file: String,
    meta: u64,
}
#[repr(C)]
struct Payload {
    saved: Saved,
    height: u64,
    linked: Digest,
    raw: Digest,
}
#[repr(C)]
struct Inputs<'a> {
    bytes: &'a [u8],
    raw: &'a Digest,
    height: &'a u64,
}
unsafe extern "Rust" {
    fn get_a() -> &'static mut Engine<0>;
    fn get_b() -> &'static mut Engine<0xb70>;
    fn raw_ext(s: *const u8, l: *const u8, x: *const u8) -> Digest;
    fn save_ext(s: *const u8, name: &str) -> Saved;
    fn add_ext(k: *mut u8, h: u64, d: &Digest, b: bool);
    fn linked_ext(t: Inputs<'_>, mode: bool) -> Digest;
    fn visor_ext(n: &&str, s: &Snapshot, loc: &std::panic::Location<'_>);
}
#[inline(never)]
fn raw<const N: usize>(s: &State<N>, log: &[u64; 22], ctx: &[u64; 98]) -> Digest {
    unsafe {
        raw_ext(
            (s as *const State<N>).cast(),
            log.as_ptr().cast(),
            ctx.as_ptr().cast(),
        )
    }
}
#[inline(never)]
fn save<const N: usize>(s: &Box<State<N>>, name: &str) -> Saved {
    unsafe { save_ext((s as *const Box<State<N>>).cast(), name) }
}
#[inline(never)]
fn add_raw(k: &mut [u64; 4], h: u64, d: &Digest) {
    unsafe { add_ext(k.as_mut_ptr().cast(), h, d, false) }
}
#[inline(never)]
fn add_link(k: &mut [u64; 4], h: u64, d: &Digest) {
    unsafe { add_ext(k.as_mut_ptr().cast(), h, d, true) }
}
#[inline(never)]
fn link_digest(t: Inputs<'_>, mode: bool) -> Digest {
    unsafe { linked_ext(t, mode) }
}
#[track_caller]
#[inline(never)]
fn visor(n: &&str, s: &Snapshot) {
    unsafe { visor_ext(n, s, std::panic::Location::caller()) }
}
const PERIODIC_ABCI_STATES: &str = "periodic_abci_states";
#[repr(transparent)]
struct Directory(String);
impl fmt::Display for Directory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}
fn dir() -> Directory {
    Directory(format!(
        "{}/data/{}",
        unsafe { &*STATIC_CONFIG }.cham_dir,
        PERIODIC_ABCI_STATES
    ))
}
#[inline(never)]
fn selector<const N: usize>(
    engine: &mut Engine<N>,
    summary: fn(&State<N>) -> Snapshot,
) -> Option<Payload> {
    let height = engine.state.locus.context.height();
    // At fixed cadence the first freeze check is bypassed, even for mode 2.
    let snapshot = height % 10_000 == 0 || engine.state.frozen();
    if engine.mode == 2 {
        return None;
    }
    let frozen = engine.state.frozen();
    let mut out = None;
    if snapshot || height % engine.state.cadence == 0 {
        let raw = raw(&engine.state, &engine.log, &engine.context);
        add_raw(&mut engine.history, height, &raw);
        if snapshot {
            let Saved { bytes, file, meta } =
                save(&engine.state, if frozen { "freeze" } else { "periodic" });
            let linked = {
                let raw_copy = raw;
                let h = height;
                link_digest(
                    Inputs {
                        bytes: &bytes,
                        raw: &raw_copy,
                        height: &h,
                    },
                    true,
                )
            };
            unsafe {
                if hour(&now()) >= 2 {
                    let dir = format!("{}/{}", dir(), {
                        let today = local(&now(), 0)
                            .expect("Local time out of range for `NaiveDateTime`")
                            .date;
                        Day(plus_days(today, -1).expect("`NaiveDate - TimeDelta` overflowed"))
                    });
                    cleanup(engine.state.chain, dir);
                }
            }
            let s = &engine.state;
            visor(&"visor_abci_state", &summary(s));
            add_link(&mut engine.linked, height, &linked);
            out = Some(Payload {
                saved: Saved { bytes, file, meta },
                height,
                linked,
                raw,
            });
        }
    }
    // Both captures precede the final clock read. Dropping the handle detaches
    // the thread before the successful dispatch updates the retained timestamp.
    let db = engine.state.db.clone();
    let daily_tar = engine.daily_tar;
    let callback = move || unsafe { maintain(db, daily_tar) };
    let c = unsafe { now() };
    if c.date != engine.maintenance.date || unsafe { hour(&c) / 3 != hour(&engine.maintenance) / 3 }
    {
        std::thread::spawn(callback);
        engine.maintenance = c;
    }
    out
}
// Compile both instantiations. Taking the addresses of shared entry points
// keeps the caller ABI visible even without the rest of the application.
#[unsafe(no_mangle)]
pub fn entry() {
    black_box(use_db as *const ());
    black_box(use_spawn as *const ());
    black_box(std::ptr::drop_in_place::<Payload> as *const ());
    black_box(link_digest as *const ());
    black_box(visor as *const ());
    black_box(selector::<0>(unsafe { get_a() }, compact_summary));
    black_box(selector::<0xb70>(unsafe { get_b() }, expanded_summary));
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(offset_of!(Engine<0>, context) == 0x20);
    assert!(offset_of!(Engine<0>, log) == 0x330);
    assert!(offset_of!(Engine<0>, linked) == 0x3e0);
    assert!(offset_of!(Engine<0>, history) == 0x400);
    assert!(offset_of!(Engine<0>, state) == 0x450);
    assert!(offset_of!(Engine<0>, maintenance) == 0x460);
    assert!(offset_of!(Engine<0>, daily_tar) == 0x46d);
    assert!(size_of::<Option<Payload>>() == 0x80);
    assert!(offset_of!(Payload, height) == 0x38);
    assert!(offset_of!(Payload, linked) == 0x40);
    assert!(offset_of!(Payload, raw) == 0x60);
};
