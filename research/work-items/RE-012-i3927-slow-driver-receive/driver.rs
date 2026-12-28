// SPDX-License-Identifier: MIT
//! Offline #115 code generation probe. Never link for execution. Only the
//! channel, control flow and measured layout constraints are under test.
//! The worker services below are opaque ABI stand-ins.
#![allow(dead_code)]
mod jem_shim;
#[global_allocator]
static ALLOC: jem_shim::Jemalloc = jem_shim::Jemalloc;
use std::{
    collections::{BTreeMap, VecDeque},
    hint::black_box,
    panic::Location,
    sync::{
        atomic::{AtomicUsize, Ordering::Relaxed},
        Arc,
    },
};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};
type Object = Box<dyn Send + Sync>;
type Ref = Arc<Object>;
#[repr(C)]
struct Row([u64; 4], Ref);
#[repr(C)]
struct Block(Vec<Row>, [u64; 8]);
#[repr(C)]
struct Hashes(Vec<u8>, Vec<u8>, u64, [u64; 5], [u64; 4]);
#[repr(C)]
struct Runner([u64; 361], *const [u8; 256]);
#[repr(C)]
struct State([u64; 38], u64);
#[repr(C)]
// Capture offsets from the constructor at 0x5a6cbc0. The zero-sized tail
// models the address at +0xb1 without assuming more captured data.
struct Driver {
    tag: u8,
    opaque: [u8; 39],
    notify: UnboundedSender<(u64, [u64; 4])>,
    queued: Arc<AtomicUsize>,
    other: [u64; 8],
    runner: Arc<Runner>,
    input: UnboundedReceiver<Block>,
    pending: Arc<AtomicUsize>,
    name: &'static str,
    source: Arc<State>,
    dest: Arc<State>,
    flag: bool,
    tail: (),
}
#[repr(C)]
struct Sampler([u64; 250], Option<Time>);
#[derive(Clone, Copy)]
#[repr(C)]
struct Time(std::num::NonZeroU32, u32, u32);
enum Rows {
    Ring(VecDeque<[u64; 5]>),
    Tree(BTreeMap<[u8; 20], [u8; 20]>),
}
#[repr(C)]
struct Snapshot([u64; 2], Rows, [u64; 2]);
#[repr(C)]
struct Action(usize, &'static str);
#[repr(C)]
struct Input<'a>(
    [u64; 4],
    &'a (),
    &'a Driver,
    &'a mut Option<Hashes>,
    &'a Snapshot,
    &'a mut (f64, u32),
    &'a mut Sampler,
    &'a Runner,
    &'a Runner,
    &'a &'static str,
);
type Reply = (Vec<u8>, [u64; 2]);
#[repr(C)]
struct Greeting<'a>(Reply, &'a State, &'a Action);
// Unknown service internals must stay out of the comparison.
extern "Rust" {
    fn ext_read(runner: &Runner, key: &str) -> Option<Hashes>;
    fn new_group(label: &str, period: f64) -> Sampler;
    fn drop_group(s: &mut Sampler);
    fn now() -> Time;
    fn delta(current: &Time, old: &Time) -> (i64, i32);
    fn record(group: &mut Sampler, count: usize, site: &Location, seconds: f64);
    fn ext_get(
        lock: &u64,
        state: &State,
        action: &Action,
        flag: usize,
        site: &Location,
    ) -> Snapshot;
    fn ext_prepare(pool: *const u8, block: &Block, flag: &bool) -> [u64; 4];
    fn ext_apply(input: Input, flag: usize) -> Option<Reply>;
    fn ext_write(state: &u64, input: Greeting, flag: usize, site: &Location);
}
impl Drop for Sampler {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { drop_group(self) }
    }
}
#[inline(never)]
unsafe fn driver(mut d: Driver) {
    let mut hashes = read(&d.runner, "hardfork_hashes").map(|h| {
        if d.tag == 0 {
            let msg = (h.3[0], [h.3[1], h.3[2], h.3[3], h.3[4]]);
            d.queued.fetch_add(1, Relaxed);
            if d.notify.send(msg).is_err() {
                d.queued.fetch_sub(1, Relaxed);
            }
        }
        h
    });
    let mut group = new_group("node_slow", 0.5);
    let mut limit = (1200.0, 0u32);
    while let Some(block) = {
        let item = d.input.blocking_recv();
        if item.is_some() {
            d.pending.fetch_sub(1, Relaxed);
        }
        item
    } {
        let current = now();
        if let Some(old) = &group.1 {
            let (s, ns) = delta(&current, old);
            let carry = s < 0 && ns > 0;
            let s = s.wrapping_add(carry as i64);
            let ns = if carry {
                ns.wrapping_sub(1000000000)
            } else {
                ns
            };
            let seconds = (s as f64 + ns as f64 / 1e9).max(0.0);
            let clamped = if seconds == f64::INFINITY {
                0.0
            } else {
                seconds
            }
            .min(60.0);
            record(&mut group, 1, Location::caller(), clamped);
        }
        group.1 = Some(current);
        {
            let state = get(
                &d.source.1,
                &d.source,
                &Action(0, "get"),
                0,
                Location::caller(),
            );
            let pre = prepare(d.runner.1.cast::<u8>().wrapping_add(128), &block, &d.flag);
            let op = "spawn_slow_abci_driver_apply_block";
            if let Some(reply) = apply(
                Input(
                    pre,
                    &d.tail,
                    &d,
                    &mut hashes,
                    &state,
                    &mut limit,
                    &mut group,
                    &d.runner,
                    &d.runner,
                    &op,
                ),
                1,
            ) {
                write(
                    &d.dest.1,
                    Greeting(
                        reply,
                        &d.dest,
                        &Action(0, "spawn_slow_abci_driver_write_greeting"),
                    ),
                    0,
                    Location::caller(),
                );
            }
        }
        drop(block.0);
    }
}
const _: () = {
    assert!(size_of::<Driver>() == 184);
    assert!(std::mem::offset_of!(Driver, input) == 0x80);
    assert!(std::mem::offset_of!(Driver, pending) == 0x88);
    assert!(std::mem::offset_of!(Driver, tail) == 0xb1);
    assert!(size_of::<Block>() == 88);
    assert!(size_of::<Hashes>() == 128);
    assert!(size_of::<Snapshot>() == 64);
    assert!(size_of::<Row>() == 40);
};
fn main() {
    black_box((
        driver as *const (),
        read as *const (),
        get as *const (),
        prepare as *const (),
        apply as *const (),
        write as *const (),
    ));
}

#[inline(never)]
unsafe fn read(runner: &Runner, key: &str) -> Option<Hashes> {
    ext_read(runner, key)
}

#[inline(never)]
unsafe fn get(
    lock: &u64,
    state: &State,
    action: &Action,
    flag: usize,
    site: &Location,
) -> Snapshot {
    ext_get(lock, state, action, flag, site)
}

#[inline(never)]
unsafe fn prepare(pool: *const u8, block: &Block, flag: &bool) -> [u64; 4] {
    ext_prepare(pool, block, flag)
}

#[inline(never)]
unsafe fn apply(input: Input, flag: usize) -> Option<Reply> {
    ext_apply(input, flag)
}

#[inline(never)]
unsafe fn write(state: &u64, input: Greeting, flag: usize, site: &Location) {
    ext_write(state, input, flag, site)
}
