//! Constructor of the execution publisher (#115 0x4dfe550).
use base::{Address, Jemalloc, sync::*};
use std::net::Ipv4Addr;
use std::sync::Arc;

#[global_allocator]
static ALLOCATOR: Jemalloc = Jemalloc;

pub struct PeerView([u64; 9]);

/// Whose view is published: the local validator key, or another mode (byte one in the node).
pub enum Mode {
    Validator(Address),
    Other(u64),
}
#[repr(C)]
pub struct Moment(std::num::NonZeroU32, u32, u32);
#[repr(C)]
pub struct Every {
    seconds: f64,
    last: Option<Moment>,
}
pub struct Refresh {
    mode: Mode,
    every: Every,
}
pub struct Sources {
    refresh: Refresh,
    view: Arc<View>,
    firewall: Arc<Firewall>,
}
type Pairs<'a> = &'a [(Ipv4Addr, Ipv4Addr)];

/// The order of the fields here is the order in which the node stores them; the offsets come from rustc.
pub struct Publisher<'a> {
    sender: Counted<PeerView>,
    pairs: Option<Pairs<'a>>,
    observer: Observer,
    execution: Arc<Execution>,
    sources: Sources,
}

pub fn publisher<'a>(
    sender: Counted<PeerView>,
    pairs: Pairs<'a>,
    execution: Arc<Execution>,
    validator: Address,
    view: Arc<View>,
    firewall: Arc<Firewall>,
) -> Publisher<'a> {
    let observer = Observer::new(None, "execution_sender", 0.01);
    Publisher {
        sender,
        pairs: Some(pairs),
        observer,
        execution,
        sources: Sources {
            refresh: Refresh {
                mode: Mode::Validator(validator),
                every: Every {
                    seconds: 30.0,
                    last: None,
                },
            },
            view,
            firewall,
        },
    }
}

fn close(one: Counted<PeerView>, more: Vec<Counted<PeerView>>) {
    drop(one);
    drop(more);
}

/// Takes the address of every user, so that all of them are compiled.
#[inline(never)]
pub fn users() {
    std::hint::black_box((publisher as *const (), close as *const ()));
}
